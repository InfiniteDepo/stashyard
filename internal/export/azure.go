// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: Content-MD5 is the transfer checksum Azure Blob verifies, not a security hash.
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"

	"github.com/infinitedepo/stashyard/internal/repo"
	azstore "github.com/infinitedepo/stashyard/internal/storage/azure"
)

type azureTarget struct {
	container *container.Client
}

func newAzureTarget(t repo.ExportTarget, sec repo.ExportSecrets) (*azureTarget, error) {
	u := t.Endpoint
	if u == "" {
		u = "https://" + t.Account + ".blob.core.windows.net"
	}
	c, err := azstore.NewContainerClient(azstore.ContainerConfig{AccountURL: u, Container: t.Container,
		Account: t.Account, AccountKey: sec.AccountKey, SASToken: sec.SASToken})
	if err != nil {
		return nil, err
	}
	return &azureTarget{container: c}, nil
}

// Put writes small files with one Put Blob request carrying the file's Content-MD5, and larger ones as blocks, each
// staged with its own Content-MD5 and committed only after the whole content matched the digest; the committed
// blob gets the whole file's MD5 as its Content-MD5 property. Azure refuses a body that does not match its MD5.
func (d *azureTarget) Put(ctx context.Context, key string, r io.Reader, o Object) error {
	sum, err := o.sha256()
	if err != nil {
		return err
	}
	hexSum := hex.EncodeToString(sum)
	meta := map[string]*string{MetadataSHA256: &hexSum}
	var contentType *string
	if o.ContentType != "" {
		contentType = &o.ContentType
	}
	b := d.container.NewBlockBlobClient(key)
	buf := make([]byte, chunkSize(o.Size, maxAzureBlocks))
	n, err := readPart(r, buf)
	if err != nil {
		return err
	}
	if n < len(buf) {
		if int64(n) != o.Size {
			return errSize(int64(n), o.Size)
		}
		if got := sha256.Sum256(buf[:n]); !bytes.Equal(got[:], sum) {
			return fmt.Errorf("content does not match %s", o.Digest)
		}
		m := md5.Sum(buf[:n]) //nolint:gosec // G401: see the import
		_, err := b.Upload(ctx, streaming.NopCloser(bytes.NewReader(buf[:n])), &blockblob.UploadOptions{
			TransactionalValidation: blob.TransferValidationTypeMD5(m[:]),
			HTTPHeaders:             &blob.HTTPHeaders{BlobContentType: contentType, BlobContentMD5: m[:]},
			Metadata:                meta,
		})
		return classifyAzure(err)
	}

	whole, wholeMD5 := sha256.New(), md5.New() //nolint:gosec // G401: see the import
	var (
		ids   []string
		total int64
	)
	for n > 0 {
		part := buf[:n]
		whole.Write(part)
		wholeMD5.Write(part)
		m := md5.Sum(part) //nolint:gosec // G401: see the import
		id := blockID(len(ids))
		if _, err := b.StageBlock(ctx, id, streaming.NopCloser(bytes.NewReader(part)), &blockblob.StageBlockOptions{
			TransactionalValidation: blob.TransferValidationTypeMD5(m[:]),
		}); err != nil {
			return classifyAzure(err)
		}
		ids = append(ids, id)
		total += int64(n)
		if n < len(buf) {
			break
		}
		if n, err = readPart(r, buf); err != nil {
			return err // the staged blocks are discarded by the service after a week
		}
	}
	if total != o.Size {
		return errSize(total, o.Size)
	}
	if !bytes.Equal(whole.Sum(nil), sum) {
		return fmt.Errorf("content does not match %s", o.Digest)
	}
	_, err = b.CommitBlockList(ctx, ids, &blockblob.CommitBlockListOptions{
		HTTPHeaders: &blob.HTTPHeaders{BlobContentType: contentType, BlobContentMD5: wholeMD5.Sum(nil)},
		Metadata:    meta,
	})
	return classifyAzure(err)
}

// blockID is the base64 block ID of block i; all IDs of a blob must have the same length.
func blockID(i int) string {
	var b [16]byte
	copy(b[:8], "stashyrd")
	binary.BigEndian.PutUint64(b[8:], uint64(i)) //nolint:gosec // G115: i is a non-negative index
	return base64.StdEncoding.EncodeToString(b[:])
}

func (d *azureTarget) Delete(ctx context.Context, key string) error {
	_, err := d.container.NewBlobClient(key).Delete(ctx, nil)
	if bloberror.HasCode(err, bloberror.BlobNotFound) {
		return nil
	}
	return classifyAzure(err)
}

// azurePermanent are error codes that retrying does not fix.
var azurePermanent = []bloberror.Code{
	bloberror.AuthenticationFailed, bloberror.AuthorizationFailure, bloberror.AuthorizationPermissionMismatch,
	bloberror.AuthorizationResourceTypeMismatch, bloberror.AuthorizationServiceMismatch,
	bloberror.AuthorizationSourceIPMismatch, bloberror.AuthorizationProtocolMismatch, bloberror.ContainerNotFound,
	bloberror.InsufficientAccountPermissions, bloberror.InvalidAuthenticationInfo, bloberror.AccountIsDisabled,
	bloberror.ContainerBeingDeleted, bloberror.ContainerDisabled,
}

// classifyAzure shortens an Azure error to its status and code (the SDK's message repeats the whole response), and
// marks those retrying cannot fix.
func classifyAzure(err error) error {
	if err == nil {
		return nil
	}
	var re *azcore.ResponseError
	if errors.As(err, &re) {
		msg := fmt.Errorf("%d %s: %s", re.StatusCode, http.StatusText(re.StatusCode), re.ErrorCode)
		if bloberror.HasCode(err, azurePermanent...) || re.StatusCode == http.StatusUnauthorized ||
			re.StatusCode == http.StatusForbidden {
			return permanent{msg}
		}
		return msg
	}
	var af *azidentity.AuthenticationFailedError
	if errors.As(err, &af) {
		return permanent{fmt.Errorf("sign in with the node's Azure identity: %s", firstLine(err.Error()))}
	}
	return err
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return s
}
