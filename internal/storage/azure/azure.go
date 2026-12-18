// SPDX-License-Identifier: Apache-2.0

// Package azure is a storage.Driver for Azure Blob Storage (and Azurite in tests).
package azure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"

	"github.com/infinitedepo/stashyard/internal/servertiming"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Config configures the Azure Blob driver. Set either ConnectionString, or AccountURL to authenticate with
// Microsoft Entra ID (workload identity, managed identity, environment or Azure CLI credentials).
type Config struct {
	ConnectionString string `yaml:"connectionString"`
	// AccountURL is e.g. "https://account.blob.core.windows.net".
	AccountURL string `yaml:"accountURL"`
	Container  string `yaml:"container"`
	// Prefix is prepended to every key, e.g. "stashyard/".
	Prefix string `yaml:"prefix"`
	// CreateContainer creates the container at startup if it is missing.
	CreateContainer bool `yaml:"createContainer"`
}

// Driver stores objects as block blobs in one container.
type Driver struct {
	container *container.Client
	prefix    string
	blockSize int64
}

var _ storage.Driver = (*Driver)(nil)

// New returns an Azure Blob driver.
func New(ctx context.Context, cfg Config) (*Driver, error) {
	if cfg.Container == "" {
		return nil, errors.New("azure storage: container is required")
	}
	var cc ContainerConfig
	switch {
	case cfg.ConnectionString != "":
		cc = ContainerConfig{ConnectionString: cfg.ConnectionString, Container: cfg.Container}
	case cfg.AccountURL != "":
		cc = ContainerConfig{AccountURL: cfg.AccountURL, Container: cfg.Container}
	default:
		return nil, errors.New("azure storage: connectionString or accountURL is required")
	}
	client, err := NewContainerClient(cc)
	if err != nil {
		return nil, fmt.Errorf("azure storage: %w", err)
	}
	d := &Driver{container: client, prefix: cfg.Prefix, blockSize: 8 << 20}
	if cfg.CreateContainer {
		if _, err := d.container.Create(ctx, nil); err != nil && !bloberror.HasCode(err, bloberror.ContainerAlreadyExists) {
			return nil, fmt.Errorf("azure storage: create container: %w", err)
		}
	}
	return d, nil
}

// ContainerConfig configures a client of one container, for the storage driver and for other Azure Blob
// destinations (export targets). Set ConnectionString, or AccountURL with at most one of AccountKey (shared key, for
// the account named Account) and SASToken; with neither, the node's Entra identity (DefaultAzureCredential) is used.
type ContainerConfig struct {
	ConnectionString string
	// AccountURL is e.g. "https://account.blob.core.windows.net".
	AccountURL string
	Container  string
	Account    string
	AccountKey string
	// SASToken is a shared access signature without the leading '?'.
	SASToken string
}

// NewContainerClient returns a client of one container.
func NewContainerClient(cfg ContainerConfig) (*container.Client, error) {
	if cfg.ConnectionString != "" {
		return container.NewClientFromConnectionString(cfg.ConnectionString, cfg.Container, nil)
	}
	u := strings.TrimSuffix(cfg.AccountURL, "/") + "/" + cfg.Container
	switch {
	case cfg.AccountKey != "":
		cred, err := azblob.NewSharedKeyCredential(cfg.Account, cfg.AccountKey)
		if err != nil {
			return nil, err
		}
		return container.NewClientWithSharedKeyCredential(u, cred, nil)
	case cfg.SASToken != "":
		return container.NewClientWithNoCredential(u+"?"+strings.TrimPrefix(cfg.SASToken, "?"), nil)
	default:
		cred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("credentials: %w", err)
		}
		return container.NewClient(u, cred, nil)
	}
}

func (d *Driver) blob(key string) (*blockblob.Client, error) {
	if err := storage.ValidateKey(key); err != nil {
		return nil, err
	}
	return d.container.NewBlockBlobClient(d.prefix + key), nil
}

func wrap(key string, err error) error {
	if bloberror.HasCode(err, bloberror.BlobNotFound, bloberror.ResourceNotFound, bloberror.CannotVerifyCopySource) {
		return fmt.Errorf("%w: %s", storage.ErrNotFound, key)
	}
	return err
}

// Put uploads blocks and commits the block list at the end, so the blob appears only when complete.
func (d *Driver) Put(ctx context.Context, key string, r io.Reader) (int64, error) {
	defer servertiming.Start(ctx, "storage-put")() // reading, hashing and sending the body, to its acknowledgement
	b, err := d.blob(key)
	if err != nil {
		return 0, err
	}
	cr := &countingReader{r: r}
	_, err = b.UploadStream(ctx, cr, &blockblob.UploadStreamOptions{BlockSize: d.blockSize, Concurrency: 2})
	return cr.n, err
}

// Get downloads the blob, with a range when only part is wanted.
func (d *Driver) Get(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	b, err := d.blob(key)
	if err != nil {
		return nil, err
	}
	if length == 0 {
		if _, err := d.Stat(ctx, key); err != nil {
			return nil, err
		}
		return io.NopCloser(strings.NewReader("")), nil
	}
	opts := &blob.DownloadStreamOptions{}
	if offset > 0 || length > 0 {
		opts.Range = blob.HTTPRange{Offset: offset, Count: max(length, 0)}
	}
	resp, err := b.DownloadStream(ctx, opts)
	if err != nil {
		return nil, wrap(key, err)
	}
	return resp.Body, nil
}

// Stat reads the blob's properties.
func (d *Driver) Stat(ctx context.Context, key string) (storage.Info, error) {
	b, err := d.blob(key)
	if err != nil {
		return storage.Info{}, err
	}
	props, err := b.GetProperties(ctx, nil)
	if err != nil {
		return storage.Info{}, wrap(key, err)
	}
	return storage.Info{Key: key, Size: deref(props.ContentLength), ModTime: deref(props.LastModified)}, nil
}

// Move starts a server-side copy, waits for it to finish, then deletes the source.
func (d *Driver) Move(ctx context.Context, src, dst string) error {
	defer servertiming.Start(ctx, "storage-move")()
	sb, err := d.blob(src)
	if err != nil {
		return err
	}
	db, err := d.blob(dst)
	if err != nil {
		return err
	}
	if _, err := d.Stat(ctx, src); err != nil {
		return err
	}
	resp, err := db.StartCopyFromURL(ctx, sb.URL(), nil)
	if err != nil {
		return wrap(src, err)
	}
	status := deref(resp.CopyStatus)
	for wait := 50 * time.Millisecond; status == blob.CopyStatusTypePending; wait = min(wait*2, 2*time.Second) {
		select {
		case <-ctx.Done():
			_, _ = db.AbortCopyFromURL(context.WithoutCancel(ctx), deref(resp.CopyID), nil)
			return ctx.Err()
		case <-time.After(wait):
		}
		props, err := db.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		status = deref(props.CopyStatus)
	}
	if status != blob.CopyStatusTypeSuccess {
		return fmt.Errorf("azure storage: copy %s to %s ended with status %q", src, dst, status)
	}
	return d.Delete(ctx, src)
}

// Delete removes the blob and its snapshots.
func (d *Driver) Delete(ctx context.Context, key string) error {
	b, err := d.blob(key)
	if err != nil {
		return err
	}
	_, err = b.Delete(ctx, &blob.DeleteOptions{DeleteSnapshots: to.Ptr(blob.DeleteSnapshotsOptionTypeInclude)})
	if err != nil && bloberror.HasCode(err, bloberror.BlobNotFound) {
		return nil
	}
	return err
}

// List pages through the flat blob listing.
func (d *Driver) List(ctx context.Context, prefix string, fn func(storage.Info) error) error {
	if err := storage.ValidatePrefix(prefix); err != nil {
		return err
	}
	pager := d.container.NewListBlobsFlatPager(&container.ListBlobsFlatOptions{Prefix: to.Ptr(d.prefix + prefix)})
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, item := range page.Segment.BlobItems {
			info := storage.Info{Key: strings.TrimPrefix(deref(item.Name), d.prefix)}
			if item.Properties != nil {
				info.Size = deref(item.Properties.ContentLength)
				info.ModTime = deref(item.Properties.LastModified)
			}
			if err := fn(info); err != nil {
				return err
			}
		}
	}
	return nil
}

// Ping reads the container's properties.
func (d *Driver) Ping(ctx context.Context) error {
	_, err := d.container.GetProperties(ctx, nil)
	return err
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}
