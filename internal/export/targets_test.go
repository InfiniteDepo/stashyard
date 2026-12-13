// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: Azure's Content-MD5
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/infinitedepo/stashyard/internal/repo"
	azstore "github.com/infinitedepo/stashyard/internal/storage/azure"
	s3store "github.com/infinitedepo/stashyard/internal/storage/s3"
)

func randomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func objectOf(b []byte) Object {
	s := sha256.Sum256(b)
	return Object{Size: int64(len(b)), Digest: "sha256:" + hex.EncodeToString(s[:]), ContentType: "application/x-test"}
}

func uniqueName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

// corruptingProxy forwards to upstream, flipping one byte of every request body when corrupt is set. It counts the
// requests that carry a body.
type corruptingProxy struct {
	*httptest.Server
	corrupt atomic.Bool
	down    atomic.Bool
	writes  atomic.Int64
}

func newProxy(t testing.TB, upstream string) *corruptingProxy {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	p := &corruptingProxy{}
	rp := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(u)
		r.Out.URL.Path, r.Out.URL.RawPath = r.In.URL.Path, r.In.URL.RawPath
		r.Out.Host = r.In.Host
	}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.down.Load() {
			http.Error(w, "down for the test", http.StatusServiceUnavailable)
			return
		}
		if r.ContentLength > 0 {
			p.writes.Add(1)
			if p.corrupt.Load() {
				b, _ := io.ReadAll(r.Body)
				b[len(b)/2] ^= 0xff
				r.Body = io.NopCloser(bytes.NewReader(b))
			}
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

// minio returns a client of the test MinIO and a new bucket on it, or skips the test.
func minio(t testing.TB) (endpoint, keyID, secret, bucket string, client *s3.Client) {
	t.Helper()
	endpoint = os.Getenv("STASHYARD_TEST_MINIO_ENDPOINT")
	if endpoint == "" {
		t.Skip("STASHYARD_TEST_MINIO_ENDPOINT not set; run test/services/up.sh")
	}
	keyID, secret = os.Getenv("STASHYARD_TEST_MINIO_ACCESS_KEY_ID"), os.Getenv("STASHYARD_TEST_MINIO_SECRET_ACCESS_KEY")
	ctx := context.Background()
	client, err := s3store.NewClient(ctx, s3store.ClientConfig{Region: "us-east-1", Endpoint: endpoint, UsePathStyle: true,
		AccessKeyID: keyID, SecretAccessKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	bucket = uniqueName("export")
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	return endpoint, keyID, secret, bucket, client
}

func s3Export(t testing.TB, endpoint, keyID, secret, bucket string) Target {
	t.Helper()
	tgt, err := NewTarget(context.Background(), repo.ExportTarget{Name: "t", Type: repo.ExportS3, Bucket: bucket,
		Region: "us-east-1", Endpoint: endpoint, Credentials: &repo.ExportCredentials{AccessKeyID: keyID}},
		repo.ExportSecrets{SecretAccessKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	return tgt
}

// compositeSHA256 is S3's checksum of a multipart object: the sha256 of the parts' sha256s, and the part count.
func compositeSHA256(b []byte) string {
	h := sha256.New()
	n := 0
	for off := 0; off < len(b); off += partSize {
		s := sha256.Sum256(b[off:min(off+partSize, len(b))])
		h.Write(s[:])
		n++
	}
	return fmt.Sprintf("%s-%d", base64.StdEncoding.EncodeToString(h.Sum(nil)), n)
}

func TestS3TargetPut(t *testing.T) {
	endpoint, keyID, secret, bucket, client := minio(t)
	tgt := s3Export(t, endpoint, keyID, secret, bucket)
	ctx := context.Background()
	for _, size := range []int{0, 1000, partSize - 1, partSize, 2 * partSize, 2*partSize + 12345} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data := randomBytes(t, size)
			o := objectOf(data)
			key := fmt.Sprintf("releases/v1/file-%d.bin", size)
			if err := tgt.Put(ctx, key, bytes.NewReader(data), o); err != nil {
				t.Fatal(err)
			}
			// Read it back from MinIO directly.
			out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(out.Body)
			_ = out.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(got)
			if !bytes.Equal(got, data) || "sha256:"+hex.EncodeToString(sum[:]) != o.Digest {
				t.Fatalf("stored %d bytes, want %d with %s", len(got), size, o.Digest)
			}
			if out.Metadata[MetadataSHA256] != strings.TrimPrefix(o.Digest, "sha256:") {
				t.Errorf("metadata %v", out.Metadata)
			}
			if aws.ToString(out.ContentType) != "application/x-test" {
				t.Errorf("content type %q", aws.ToString(out.ContentType))
			}
			// The service verified and kept the checksum Stashyard sent.
			head, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key, ChecksumMode: types.ChecksumModeEnabled})
			if err != nil {
				t.Fatal(err)
			}
			want := base64.StdEncoding.EncodeToString(sum[:])
			if size >= partSize {
				want = compositeSHA256(data)
			}
			if got := aws.ToString(head.ChecksumSHA256); got != want {
				t.Errorf("stored checksum %q, want %q", got, want)
			}
		})
	}
}

func TestS3TargetRefusesBadContent(t *testing.T) {
	endpoint, keyID, secret, bucket, client := minio(t)
	ctx := context.Background()
	exists := func(key string) bool {
		_, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
		return err == nil
	}
	for _, size := range []int{1000, 2*partSize + 10} {
		data := randomBytes(t, size)
		o := objectOf(data)

		// The blob store's content does not match the digest: nothing is written.
		bad := bytes.Clone(data)
		bad[len(bad)-1] ^= 1
		key := fmt.Sprintf("bad-source-%d", size)
		if err := s3Export(t, endpoint, keyID, secret, bucket).Put(ctx, key, bytes.NewReader(bad), o); err == nil || exists(key) {
			t.Fatalf("%d bytes: content not matching the digest was stored (err %v)", size, err)
		}

		// A body damaged on the way: the service refuses it.
		p := newProxy(t, endpoint)
		p.corrupt.Store(true)
		key = fmt.Sprintf("bad-transfer-%d", size)
		if err := s3Export(t, p.URL, keyID, secret, bucket).Put(ctx, key, bytes.NewReader(data), o); err == nil || exists(key) {
			t.Fatalf("%d bytes: a body damaged in transfer was stored (err %v)", size, err)
		}
	}
}

func TestS3TargetDeleteAndErrors(t *testing.T) {
	endpoint, keyID, secret, bucket, client := minio(t)
	ctx := context.Background()
	tgt := s3Export(t, endpoint, keyID, secret, bucket)
	data := []byte("to delete")
	if err := tgt.Put(ctx, "d/x.txt", bytes.NewReader(data), objectOf(data)); err != nil {
		t.Fatal(err)
	}
	for range 2 { // deleting a missing file is fine
		if err := tgt.Delete(ctx, "d/x.txt"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: aws.String("d/x.txt")}); err == nil {
		t.Fatal("not deleted")
	}

	err := s3Export(t, endpoint, keyID, "wrong-secret", bucket).Put(ctx, "k", bytes.NewReader(data), objectOf(data))
	if !IsPermanent(err) || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("bad credentials: %v (permanent %v)", err, IsPermanent(err))
	}
	err = s3Export(t, endpoint, keyID, secret, "no-such-bucket-here").Put(ctx, "k", bytes.NewReader(data), objectOf(data))
	if !IsPermanent(err) || !strings.Contains(err.Error(), "NoSuchBucket") {
		t.Fatalf("missing bucket: %v", err)
	}
	if err := s3Export(t, endpoint, keyID, secret, "no-such-bucket-here").Delete(ctx, "k"); !IsPermanent(err) {
		t.Fatalf("delete in a missing bucket: %v", err)
	}
	p := newProxy(t, endpoint)
	p.down.Store(true)
	err = s3Export(t, p.URL, keyID, secret, bucket).Put(ctx, "k", bytes.NewReader(data), objectOf(data))
	if err == nil || IsPermanent(err) {
		t.Fatalf("an unavailable target: %v (permanent %v), want a retryable error", err, IsPermanent(err))
	}
}

// azurite returns the test Azurite's account, key and blob endpoint, and a new container, or skips the test.
func azurite(t testing.TB) (account, key, endpoint, containerName string, c *container.Client) {
	t.Helper()
	cs := os.Getenv("STASHYARD_TEST_AZURE_CONNECTION_STRING")
	if cs == "" {
		t.Skip("STASHYARD_TEST_AZURE_CONNECTION_STRING not set; run test/services/up.sh")
	}
	for kv := range strings.SplitSeq(cs, ";") {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "AccountName":
			account = v
		case "AccountKey":
			key = v
		case "BlobEndpoint":
			endpoint = v
		}
	}
	containerName = uniqueName("export")
	c, err := azstore.NewContainerClient(azstore.ContainerConfig{ConnectionString: cs, Container: containerName})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Create(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	return account, key, endpoint, containerName, c
}

func azureExport(t testing.TB, account, endpoint, containerName string, sec repo.ExportSecrets) Target {
	t.Helper()
	tgt, err := NewTarget(context.Background(), repo.ExportTarget{Name: "t", Type: repo.ExportAzure, Account: account,
		Container: containerName, Endpoint: endpoint}, sec)
	if err != nil {
		t.Fatal(err)
	}
	return tgt
}

func TestAzureTargetPut(t *testing.T) {
	account, key, endpoint, name, c := azurite(t)
	tgt := azureExport(t, account, endpoint, name, repo.ExportSecrets{AccountKey: key})
	ctx := context.Background()
	for _, size := range []int{0, 1000, partSize, 2*partSize + 12345} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data := randomBytes(t, size)
			o := objectOf(data)
			k := fmt.Sprintf("releases/v1/file-%d.bin", size)
			if err := tgt.Put(ctx, k, bytes.NewReader(data), o); err != nil {
				t.Fatal(err)
			}
			b := c.NewBlobClient(k)
			resp, err := b.DownloadStream(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("stored %d bytes, want %d", len(got), size)
			}
			props, err := b.GetProperties(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if v := props.Metadata[MetadataSHA256]; v == nil || *v != strings.TrimPrefix(o.Digest, "sha256:") {
				// Azure may report metadata keys capitalized.
				if v2 := props.Metadata["Sha256"]; v2 == nil || *v2 != strings.TrimPrefix(o.Digest, "sha256:") {
					t.Errorf("metadata %v", props.Metadata)
				}
			}
			m := md5.Sum(data) //nolint:gosec // G401: Azure's Content-MD5
			if !bytes.Equal(props.ContentMD5, m[:]) {
				t.Errorf("Content-MD5 %x, want %x", props.ContentMD5, m)
			}
			if aws.ToString(props.ContentType) != "application/x-test" {
				t.Errorf("content type %q", aws.ToString(props.ContentType))
			}
		})
	}
}

func TestAzureTargetRefusesBadContent(t *testing.T) {
	account, key, endpoint, name, c := azurite(t)
	ctx := context.Background()
	exists := func(k string) bool {
		_, err := c.NewBlobClient(k).GetProperties(ctx, nil)
		return err == nil
	}
	for _, size := range []int{2*partSize + 10, 1000} {
		data := randomBytes(t, size)
		o := objectOf(data)
		bad := bytes.Clone(data)
		bad[len(bad)-1] ^= 1
		k := fmt.Sprintf("bad-source-%d", size)
		tgt := azureExport(t, account, endpoint, name, repo.ExportSecrets{AccountKey: key})
		if err := tgt.Put(ctx, k, bytes.NewReader(bad), o); err == nil || exists(k) {
			t.Fatalf("%d bytes: content not matching the digest was stored (err %v)", size, err)
		}
		// Shared key signatures do not cover the body: only Content-MD5 lets the service refuse a damaged one.
		p := newProxy(t, endpoint)
		p.corrupt.Store(true)
		u, _ := url.Parse(endpoint)
		k = fmt.Sprintf("bad-transfer-%d", size)
		err := azureExport(t, account, p.URL+u.Path, name, repo.ExportSecrets{AccountKey: key}).Put(ctx, k, bytes.NewReader(data), o)
		if err == nil || exists(k) {
			t.Fatalf("%d bytes: a body damaged in transfer was stored (err %v)", size, err)
		}
		if !strings.Contains(err.Error(), "Md5Mismatch") {
			t.Errorf("damaged body: %v, want Md5Mismatch", err)
		}
	}
}

func TestAzureTargetDeleteSASAndErrors(t *testing.T) {
	account, key, endpoint, name, c := azurite(t)
	ctx := context.Background()
	data := []byte("to delete")
	tgt := azureExport(t, account, endpoint, name, repo.ExportSecrets{AccountKey: key})
	if err := tgt.Put(ctx, "d/x.txt", bytes.NewReader(data), objectOf(data)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := tgt.Delete(ctx, "d/x.txt"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.NewBlobClient("d/x.txt").GetProperties(ctx, nil); !bloberror.HasCode(err, bloberror.BlobNotFound) {
		t.Fatalf("not deleted: %v", err)
	}

	// A SAS token for the container.
	sas, err := containerSAS(account, key, name)
	if err != nil {
		t.Fatal(err)
	}
	if err := azureExport(t, account, endpoint, name, repo.ExportSecrets{SASToken: sas}).
		Put(ctx, "sas.txt", bytes.NewReader(data), objectOf(data)); err != nil {
		t.Fatalf("with a SAS token: %v", err)
	}

	wrongKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	err = azureExport(t, account, endpoint, name, repo.ExportSecrets{AccountKey: wrongKey}).
		Put(ctx, "k", bytes.NewReader(data), objectOf(data))
	if !IsPermanent(err) || !strings.Contains(err.Error(), "403") {
		t.Fatalf("bad credentials: %v (permanent %v)", err, IsPermanent(err))
	}
	err = azureExport(t, account, endpoint, "no-such-container", repo.ExportSecrets{AccountKey: key}).
		Put(ctx, "k", bytes.NewReader(data), objectOf(data))
	if !IsPermanent(err) || !strings.Contains(err.Error(), "ContainerNotFound") {
		t.Fatalf("missing container: %v", err)
	}
	p := newProxy(t, endpoint)
	p.down.Store(true)
	u, _ := url.Parse(endpoint)
	err = azureExport(t, account, p.URL+u.Path, name, repo.ExportSecrets{AccountKey: key}).
		Put(ctx, "k", bytes.NewReader(data), objectOf(data))
	if err == nil || IsPermanent(err) {
		t.Fatalf("an unavailable target: %v, want a retryable error", err)
	}
}

// containerSAS signs a SAS token for the container with the account key, as an operator would hand one out.
func containerSAS(account, key, name string) (string, error) {
	cred, err := azblob.NewSharedKeyCredential(account, key)
	if err != nil {
		return "", err
	}
	q, err := sas.BlobSignatureValues{
		Protocol: sas.ProtocolHTTPSandHTTP, ExpiryTime: time.Now().Add(time.Hour), ContainerName: name,
		Permissions: (&sas.ContainerPermissions{Read: true, Write: true, Create: true, Delete: true}).String(),
	}.SignWithSharedKey(cred)
	if err != nil {
		return "", err
	}
	return q.Encode(), nil
}
