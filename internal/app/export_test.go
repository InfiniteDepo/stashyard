// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/export"
	azstore "github.com/infinitedepo/stashyard/internal/storage/azure"
	s3store "github.com/infinitedepo/stashyard/internal/storage/s3"
)

// exportTargets are the test MinIO and Azurite, each with a new bucket or container.
type exportTargets struct {
	minioURL, minioKey, minioSecret, bucket string
	s3                                      *s3.Client
	azAccount, azKey, azURL, containerName  string
	az                                      *container.Client
}

func newExportTargets(t *testing.T) *exportTargets {
	t.Helper()
	e := &exportTargets{minioURL: os.Getenv("STASHYARD_TEST_MINIO_ENDPOINT"),
		minioKey: os.Getenv("STASHYARD_TEST_MINIO_ACCESS_KEY_ID"), minioSecret: os.Getenv("STASHYARD_TEST_MINIO_SECRET_ACCESS_KEY")}
	cs := os.Getenv("STASHYARD_TEST_AZURE_CONNECTION_STRING")
	if e.minioURL == "" || cs == "" {
		t.Skip("STASHYARD_TEST_MINIO_ENDPOINT or STASHYARD_TEST_AZURE_CONNECTION_STRING not set; run test/services/up.sh")
	}
	ctx := context.Background()
	var err error
	e.s3, err = s3store.NewClient(ctx, s3store.ClientConfig{Region: "us-east-1", Endpoint: e.minioURL, UsePathStyle: true,
		AccessKeyID: e.minioKey, SecretAccessKey: e.minioSecret})
	if err != nil {
		t.Fatal(err)
	}
	e.bucket = fmt.Sprintf("export-%d", time.Now().UnixNano())
	if _, err := e.s3.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &e.bucket}); err != nil {
		t.Fatal(err)
	}
	for kv := range strings.SplitSeq(cs, ";") {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "AccountName":
			e.azAccount = v
		case "AccountKey":
			e.azKey = v
		case "BlobEndpoint":
			e.azURL = v
		}
	}
	e.containerName = fmt.Sprintf("export-%d", time.Now().UnixNano())
	if e.az, err = azstore.NewContainerClient(azstore.ContainerConfig{ConnectionString: cs, Container: e.containerName}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.az.Create(ctx, nil); err != nil {
		t.Fatal(err)
	}
	return e
}

// s3JSON is an s3 export target on the test MinIO at endpoint (MinIO itself, or a proxy in front of it).
func (e *exportTargets) s3JSON(name, endpoint, secret string, deletes bool) string {
	return fmt.Sprintf(`{"name":%q,"type":"s3","bucket":%q,"region":"us-east-1","prefix":"mirror","endpoint":%q,"deletes":%t,
		"credentials":{"accessKeyID":%q,"secretAccessKey":%q}}`, name, e.bucket, endpoint, deletes, e.minioKey, secret)
}

func (e *exportTargets) azureJSON(name string, deletes bool) string {
	return e.azureJSONAt(name, e.azURL, e.azKey, deletes)
}

// azureJSONAt is an azure export target on the test Azurite at endpoint (Azurite itself, or a proxy in front of it).
func (e *exportTargets) azureJSONAt(name, endpoint, key string, deletes bool) string {
	return fmt.Sprintf(`{"name":%q,"type":"azure","account":%q,"container":%q,"prefix":"archive/","endpoint":%q,"deletes":%t,
		"credentials":{"accountKey":%q}}`, name, e.azAccount, e.containerName, endpoint, deletes, key)
}

// azureProxy is a countingProxy in front of Azurite, and the export endpoint that goes through it.
func (e *exportTargets) azureProxy(t *testing.T) (*countingProxy, string) {
	t.Helper()
	u, err := url.Parse(e.azURL)
	if err != nil {
		t.Fatal(err)
	}
	p := newCountingProxy(t, u.Scheme+"://"+u.Host)
	return p, p.URL + u.Path
}

// s3Object reads a file from the bucket directly, not through Stashyard. ok is false if it is missing.
func (e *exportTargets) s3Object(t *testing.T, key string) (data []byte, meta map[string]string, ok bool) {
	t.Helper()
	out, err := e.s3.GetObject(context.Background(), &s3.GetObjectInput{Bucket: &e.bucket, Key: &key})
	if err != nil {
		if strings.Contains(err.Error(), "NoSuchKey") {
			return nil, nil, false
		}
		t.Fatal(err)
	}
	defer func() { _ = out.Body.Close() }()
	data, err = io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	return data, out.Metadata, true
}

// azureObject reads a blob from the container directly.
func (e *exportTargets) azureObject(t *testing.T, key string) (data []byte, ok bool) {
	t.Helper()
	resp, err := e.az.NewBlobClient(key).DownloadStream(context.Background(), nil)
	if bloberror.HasCode(err, bloberror.BlobNotFound) {
		return nil, false
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err = io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return data, true
}

type exportStatus struct {
	Pending       int64  `json:"pending"`
	Failed        int64  `json:"failed"`
	LastError     string `json:"lastError"`
	FailedExports []struct {
		ID       int64  `json:"id"`
		Target   string `json:"target"`
		Path     string `json:"path"`
		Attempts int    `json:"attempts"`
	} `json:"failedExports"`
}

func getExportStatus(t *testing.T, base, repoName string) exportStatus {
	t.Helper()
	r := do(t, "GET", base+"/api/v1/repositories/"+repoName+"/exports", nil, admin)
	if r.code != http.StatusOK {
		t.Fatalf("export status: %d %s", r.code, r.body)
	}
	var st exportStatus
	r.json(t, &st)
	return st
}

// waitExports waits until cond holds for the repository's export status.
func waitExports(t *testing.T, base, repoName string, what string, cond func(exportStatus) bool) exportStatus {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		st := getExportStatus(t, base, repoName)
		if cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s: status %+v", what, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func drained(st exportStatus) bool { return st.Pending == 0 }

func upload(t *testing.T, base, path string, data []byte) {
	t.Helper()
	if r := do(t, "PUT", base+"/generic/"+path, bytes.NewReader(data), admin); r.code != http.StatusCreated {
		t.Fatalf("upload %s: %d %s", path, r.code, r.body)
	}
}

func randomData(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func fastExports(c *config.Config) {
	c.Exports.Backoff = 50 * time.Millisecond
	c.Exports.MaxBackoff = 200 * time.Millisecond
	c.Exports.MaxAttempts = 100
}

// TestExportTargetsEndToEnd uploads small and large files to a generic local repository with an S3 (MinIO) and an
// Azure (Azurite) export target, and reads them back from the bucket and container directly.
func TestExportTargetsEndToEnd(t *testing.T) {
	e := newExportTargets(t)
	nodes := clusterWith(t, 2, fastExports)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, fmt.Sprintf(`{"name":"exported","format":"generic","kind":"local","local":{"allowOverwrite":true,
		"exportTargets":[%s,%s]}}`, e.s3JSON("minio", e.minioURL, e.minioSecret, true), e.azureJSON("azurite", false)))

	// Secrets are write-only: shown as set, never returned.
	r := do(t, "GET", b+"/api/v1/repositories/exported", nil, admin)
	if r.code != http.StatusOK || bytes.Contains(r.body, []byte(e.minioSecret)) || bytes.Contains(r.body, []byte(e.azKey)) ||
		!bytes.Contains(r.body, []byte(`"secretAccessKeySet":true`)) || !bytes.Contains(r.body, []byte(`"accountKeySet":true`)) {
		t.Fatalf("repository: %d %s", r.code, r.body)
	}

	small, large := randomData(t, 4096), randomData(t, 20<<20+777) // the large one is a multipart / block upload
	upload(t, a, "exported/dist/small.bin", small)
	upload(t, b, "exported/dist/v1/large.bin", large)
	waitExports(t, a, "exported", "the exports", drained)
	for path, want := range map[string][]byte{"dist/small.bin": small, "dist/v1/large.bin": large} {
		got, meta, ok := e.s3Object(t, "mirror/"+path)
		if !ok || len(got) != len(want) || hexSum(got) != hexSum(want) || meta[export.MetadataSHA256] != hexSum(want) {
			t.Errorf("s3 mirror/%s: present %v, %d bytes, sha256 %s, metadata %v; want %d bytes, %s",
				path, ok, len(got), hexSum(got), meta, len(want), hexSum(want))
		}
		got, ok = e.azureObject(t, "archive/"+path)
		if !ok || len(got) != len(want) || hexSum(got) != hexSum(want) {
			t.Errorf("azure archive/%s: present %v, %d bytes, want %d", path, ok, len(got), len(want))
		}
	}

	// An overwrite updates both targets.
	v2 := randomData(t, 1000)
	upload(t, b, "exported/dist/small.bin", v2)
	waitExports(t, a, "exported", "the overwrite", drained)
	if got, _, _ := e.s3Object(t, "mirror/dist/small.bin"); hexSum(got) != hexSum(v2) {
		t.Error("the overwrite did not reach s3")
	}
	if got, _ := e.azureObject(t, "archive/dist/small.bin"); hexSum(got) != hexSum(v2) {
		t.Error("the overwrite did not reach azure")
	}

	// A deletion reaches only the target with deletes set.
	if r := do(t, "DELETE", a+"/generic/exported/dist/small.bin", nil, admin); r.code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", r.code, r.body)
	}
	waitExports(t, a, "exported", "the deletion", drained)
	if _, _, ok := e.s3Object(t, "mirror/dist/small.bin"); ok {
		t.Error("the deletion did not reach the s3 target, which has deletes: true")
	}
	if _, ok := e.azureObject(t, "archive/dist/small.bin"); !ok {
		t.Error("the deletion reached the azure target, which has deletes: false")
	}

	// Validation: only generic local repositories, http only where no token travels in clear text.
	for _, body := range []string{
		`{"name":"x1","format":"npm","kind":"local","local":{"exportTargets":[{"name":"t","type":"s3","bucket":"bucket-1"}]}}`,
		`{"name":"x2","format":"generic","kind":"local","local":{"exportTargets":[{"name":"t","type":"azure","account":"acct1","container":"files","endpoint":"http://blob.example.org/acct1","credentials":{"sasToken":"sv=x"}}]}}`,
		`{"name":"x3","format":"generic","kind":"local","local":{"exportTargets":[{"name":"t","type":"s3","bucket":"bucket-1","credentials":{"accessKeyID":"AKIDEXAMPLE"}}]}}`,
		`{"name":"x4","format":"generic","kind":"local","local":{"exportTargets":[{"name":"t","type":"gcs","bucket":"bucket-1"}]}}`,
	} {
		if r := do(t, "POST", a+"/api/v1/repositories", strings.NewReader(body), admin); r.code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", body, r.code, r.body)
		}
	}
}

// TestExportTargetDownThenRecovers: the target is down when the file is uploaded; the export is retried and the
// file arrives intact once the target is back.
func TestExportTargetDownThenRecovers(t *testing.T) {
	e := newExportTargets(t)
	p := newCountingProxy(t, e.minioURL)
	p.down.Store(true)
	nodes := clusterWith(t, 1, fastExports)
	a := nodes[0].url
	createRepo(t, a, fmt.Sprintf(`{"name":"flaky","format":"generic","kind":"local","local":{"exportTargets":[%s]}}`,
		e.s3JSON("minio", p.URL, e.minioSecret, false)))
	data := randomData(t, 9<<20) // two parts
	upload(t, a, "flaky/big.bin", data)
	st := waitExports(t, a, "flaky", "a retried export", func(st exportStatus) bool { return st.LastError != "" })
	if st.Pending != 1 || !strings.Contains(st.LastError, "export target minio") {
		t.Fatalf("while down: %+v", st)
	}
	p.down.Store(false)
	waitExports(t, a, "flaky", "the export", drained)
	got, meta, ok := e.s3Object(t, "mirror/big.bin")
	if !ok || hexSum(got) != hexSum(data) || meta[export.MetadataSHA256] != hexSum(data) {
		t.Fatalf("after recovery: present %v, %d bytes", ok, len(got))
	}
}

// TestExportBadCredentials: a target refusing the credentials fails the export at once with a clear error, counted
// in the metrics; after the credentials are fixed, a retry (audited) exports the file.
func TestExportBadCredentials(t *testing.T) {
	e := newExportTargets(t)
	nodes := clusterWith(t, 1, fastExports)
	a := nodes[0].url
	createRepo(t, a, fmt.Sprintf(`{"name":"badcreds","format":"generic","kind":"local","local":{"exportTargets":[%s]}}`,
		e.s3JSON("minio", e.minioURL, "not-the-secret", false)))
	data := []byte("refused")
	upload(t, a, "badcreds/f.txt", data)
	st := waitExports(t, a, "badcreds", "the failure", func(st exportStatus) bool { return st.Failed == 1 })
	if st.Pending != 0 || len(st.FailedExports) != 1 || st.FailedExports[0].Attempts != 1 ||
		st.FailedExports[0].Path != "f.txt" || st.FailedExports[0].Target != "minio" ||
		!strings.Contains(st.LastError, "export target minio (s3 bucket "+e.bucket+"): SignatureDoesNotMatch") {
		t.Fatalf("status %+v", st)
	}
	nodes[0].app.Metrics.Refresh(context.Background())
	r := do(t, "GET", a+"/metrics", nil, admin)
	for _, want := range []string{`stashyard_exports_total{result="failed"}`, `stashyard_export_queue_depth{state="failed"} 1`,
		`stashyard_export_queue_depth{state="pending"} 0`, `stashyard_export_lag_seconds 0`} {
		if !bytes.Contains(r.body, []byte(want)) {
			t.Errorf("/metrics lacks %s", want)
		}
	}

	// Fix the secret (the other settings unchanged), then retry.
	r = do(t, "GET", a+"/api/v1/repositories/badcreds", nil, admin)
	var rp map[string]any
	r.json(t, &rp)
	tg := rp["local"].(map[string]any)["exportTargets"].([]any)[0].(map[string]any)
	tg["credentials"].(map[string]any)["secretAccessKey"] = e.minioSecret
	body, _ := json.Marshal(rp)
	if r := do(t, "PUT", a+"/api/v1/repositories/badcreds", bytes.NewReader(body), admin); r.code != http.StatusOK {
		t.Fatalf("update: %d %s", r.code, r.body)
	}
	r = do(t, "POST", a+"/api/v1/repositories/badcreds/exports/retry", strings.NewReader(`{}`), admin)
	if r.code != http.StatusOK || !bytes.Contains(r.body, []byte(`"retried":1`)) {
		t.Fatalf("retry: %d %s", r.code, r.body)
	}
	waitExports(t, a, "badcreds", "the retried export", func(st exportStatus) bool { return st.Pending == 0 && st.Failed == 0 })
	if got, _, ok := e.s3Object(t, "mirror/f.txt"); !ok || !bytes.Equal(got, data) {
		t.Fatal("the retried export did not arrive")
	}
	r = do(t, "GET", a+"/api/v1/audit?action=export.retry", nil, admin)
	if r.code != http.StatusOK || !bytes.Contains(r.body, []byte(`"export.retry"`)) || !bytes.Contains(r.body, []byte(`badcreds`)) {
		t.Fatalf("audit: %d %s", r.code, r.body)
	}
	// Other repositories have no export status.
	createRepo(t, a, `{"name":"plain-remote","format":"generic","kind":"remote","remote":{"url":"https://registry.example.org/files"}}`)
	if r := do(t, "GET", a+"/api/v1/repositories/plain-remote/exports", nil, admin); r.code != http.StatusBadRequest {
		t.Errorf("export status of a remote repository: %d", r.code)
	}
}

// TestExportExactlyOnceAcrossNodes: two nodes on one database export every file exactly once, and a file uploaded
// through a node that never exports (as if it died right after the upload commit) is exported by the other.
func TestExportExactlyOnceAcrossNodes(t *testing.T) {
	e := newExportTargets(t)
	p := newCountingProxy(t, e.minioURL)
	nodes := clusterWith(t, 2, func(c *config.Config) {
		fastExports(c)
		c.Exports.Workers = 4
		if c.Node.ID == "node-a" {
			c.Exports.Workers = 0 // node-a commits uploads but never exports them
		}
	})
	// Uploads through node-a only, then through both.
	createRepo(t, nodes[0].url, fmt.Sprintf(`{"name":"twice","format":"generic","kind":"local","local":{"exportTargets":[%s]}}`,
		e.s3JSON("minio", p.URL, e.minioSecret, false)))
	const files = 24
	want := map[string][]byte{}
	for i := range files {
		path := fmt.Sprintf("f/%02d.bin", i)
		want[path] = randomData(t, 512+i)
		upload(t, nodes[i%2].url, "twice/"+path, want[path])
	}
	waitExports(t, nodes[0].url, "twice", "the exports", drained)
	for path, data := range want {
		if n := p.puts("/" + e.bucket + "/mirror/" + path); n != 1 {
			t.Errorf("%s written %d times, want once", path, n)
		}
		if got, _, ok := e.s3Object(t, "mirror/"+path); !ok || !bytes.Equal(got, data) {
			t.Errorf("%s: not exported intact", path)
		}
	}
}

// TestExportAzureDownThenRecovers: as TestExportTargetDownThenRecovers, with an Azure target: a block blob of
// several blocks arrives intact once Azurite answers again.
func TestExportAzureDownThenRecovers(t *testing.T) {
	e := newExportTargets(t)
	p, endpoint := e.azureProxy(t)
	p.down.Store(true)
	nodes := clusterWith(t, 1, fastExports)
	a := nodes[0].url
	createRepo(t, a, fmt.Sprintf(`{"name":"flaky-az","format":"generic","kind":"local","local":{"exportTargets":[%s]}}`,
		e.azureJSONAt("azurite", endpoint, e.azKey, false)))
	data := randomData(t, 9<<20) // two blocks
	upload(t, a, "flaky-az/big.bin", data)
	st := waitExports(t, a, "flaky-az", "a retried export", func(st exportStatus) bool { return st.LastError != "" })
	if st.Pending != 1 || !strings.Contains(st.LastError, "export target azurite (azure container "+e.containerName) ||
		!strings.Contains(st.LastError, "503") {
		t.Fatalf("while down: %+v", st)
	}
	p.down.Store(false)
	waitExports(t, a, "flaky-az", "the export", drained)
	if got, ok := e.azureObject(t, "archive/big.bin"); !ok || hexSum(got) != hexSum(data) {
		t.Fatalf("after recovery: present %v, %d bytes", ok, len(got))
	}
}

// TestExportAzureBadCredentials: an account key Azure refuses fails the export at once with a clear error; with the
// key fixed, a retry exports the file.
func TestExportAzureBadCredentials(t *testing.T) {
	e := newExportTargets(t)
	nodes := clusterWith(t, 1, fastExports)
	a := nodes[0].url
	wrongKey := base64.StdEncoding.EncodeToString(randomData(t, 64))
	createRepo(t, a, fmt.Sprintf(`{"name":"badkey","format":"generic","kind":"local","local":{"exportTargets":[%s]}}`,
		e.azureJSONAt("azurite", e.azURL, wrongKey, false)))
	data := []byte("refused by azure")
	upload(t, a, "badkey/f.txt", data)
	st := waitExports(t, a, "badkey", "the failure", func(st exportStatus) bool { return st.Failed == 1 })
	want := "export target azurite (azure container " + e.containerName + " of account " + e.azAccount + "): 403 Forbidden"
	if st.Pending != 0 || len(st.FailedExports) != 1 || st.FailedExports[0].Attempts != 1 ||
		!strings.HasPrefix(st.LastError, want) || strings.Contains(st.LastError, wrongKey) {
		t.Fatalf("status %+v, want the error to start with %q", st, want)
	}
	nodes[0].app.Metrics.Refresh(context.Background())
	if r := do(t, "GET", a+"/metrics", nil, admin); !bytes.Contains(r.body, []byte(`stashyard_export_queue_depth{state="failed"} 1`)) {
		t.Error("/metrics does not count the failed export")
	}

	r := do(t, "GET", a+"/api/v1/repositories/badkey", nil, admin)
	var rp map[string]any
	r.json(t, &rp)
	tg := rp["local"].(map[string]any)["exportTargets"].([]any)[0].(map[string]any)
	tg["credentials"].(map[string]any)["accountKey"] = e.azKey
	body, _ := json.Marshal(rp)
	if r := do(t, "PUT", a+"/api/v1/repositories/badkey", bytes.NewReader(body), admin); r.code != http.StatusOK {
		t.Fatalf("update: %d %s", r.code, r.body)
	}
	if r := do(t, "POST", a+"/api/v1/repositories/badkey/exports/retry", strings.NewReader(`{}`), admin); r.code != http.StatusOK {
		t.Fatalf("retry: %d %s", r.code, r.body)
	}
	waitExports(t, a, "badkey", "the retried export", func(st exportStatus) bool { return st.Pending == 0 && st.Failed == 0 })
	if got, ok := e.azureObject(t, "archive/f.txt"); !ok || !bytes.Equal(got, data) {
		t.Fatal("the retried export did not arrive")
	}
}

// TestExportNodeDiesMidExport: of two nodes, the one that claims an export loses its database in the middle of
// copying (as good as dead to the cluster). It stops once it cannot renew its lease, the lease expires, and the
// other node exports the file.
func TestExportNodeDiesMidExport(t *testing.T) {
	e := newExportTargets(t)
	p := newCountingProxy(t, e.minioURL)
	p.hold.Store(1) // the first upload request hangs, as a node's would while it dies
	dbs := map[string]*tcpProxy{}
	nodes := clusterWith(t, 2, func(c *config.Config) {
		fastExports(c)
		c.Exports.Lease = time.Second
		u, err := url.Parse(c.Database.URL)
		if err != nil {
			t.Fatal(err)
		}
		px := newTCPProxy(t, u.Host)
		dbs[c.Node.ID] = px
		u.Host = px.addr()
		c.Database.URL = u.String()
	})
	createRepo(t, nodes[0].url, fmt.Sprintf(`{"name":"dying","format":"generic","kind":"local","local":{"exportTargets":[%s]}}`,
		e.s3JSON("minio", p.URL, e.minioSecret, false)))
	data := randomData(t, 3000)
	upload(t, nodes[0].url, "dying/f.bin", data)

	var claimedBy string
	waitFor(t, func() bool {
		err := nodes[0].app.Pool.QueryRow(context.Background(),
			"SELECT coalesce(locked_by, '') FROM export_outbox WHERE state = 'running'").Scan(&claimedBy)
		return err == nil && claimedBy != "" && p.held.Load() == 1
	})
	survivor := nodes[0]
	if claimedBy == "node-a" {
		survivor = nodes[1]
	}
	dbs[claimedBy].pause() // the claiming node is cut off from the database
	t.Cleanup(dbs[claimedBy].resume)

	waitExports(t, survivor.url, "dying", "the export by the survivor", drained)
	if got, _, ok := e.s3Object(t, "mirror/f.bin"); !ok || !bytes.Equal(got, data) {
		t.Fatal("the file was not exported intact")
	}
	// The cut-off node gave up its upload once it could not renew its lease, rather than finish it alongside.
	waitFor(t, func() bool { return p.let.Load() == 1 })
	if n := p.puts("/" + e.bucket + "/mirror/f.bin"); n != 2 {
		t.Errorf("%d upload requests, want 2: the dead node's, never completed, and the survivor's", n)
	}
}

// TestExportCleanupAndRestore: a cleanup run deletes the file at the target with deletes (not at the other), and a
// restore from the trash exports it again.
func TestExportCleanupAndRestore(t *testing.T) {
	e := newExportTargets(t)
	nodes := clusterWith(t, 1, fastExports)
	a := nodes[0].url
	createRepo(t, a, fmt.Sprintf(`{"name":"cleaned","format":"generic","kind":"local",
		"cleanup":{"rules":[{"name":"snapshots","paths":["snapshots/**"],"action":"cleanup","olderThan":"30d"}]},
		"local":{"exportTargets":[%s,%s]}}`, e.s3JSON("minio", e.minioURL, e.minioSecret, true), e.azureJSON("azurite", false)))
	data := randomData(t, 2048)
	upload(t, a, "cleaned/snapshots/old.bin", data)
	upload(t, a, "cleaned/snapshots/new.bin", []byte("the newest is kept")) // cleanup never takes the newest
	waitExports(t, a, "cleaned", "the upload", drained)
	if _, _, ok := e.s3Object(t, "mirror/snapshots/old.bin"); !ok {
		t.Fatal("not exported")
	}
	if _, err := nodes[0].app.Pool.Exec(context.Background(),
		"UPDATE artifacts SET updated_at = now() - interval '40 days' WHERE path = 'snapshots/old.bin'"); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 202, "POST", a+"/api/v1/repositories/cleaned/cleanup/run", "", admin)
	waitFor(t, func() bool {
		return do(t, "GET", a+"/generic/cleaned/snapshots/old.bin", nil, admin).code == http.StatusNotFound
	})
	waitExports(t, a, "cleaned", "the cleanup's deletion", func(st exportStatus) bool {
		_, _, ok := e.s3Object(t, "mirror/snapshots/old.bin")
		return drained(st) && !ok
	})
	if _, ok := e.azureObject(t, "archive/snapshots/old.bin"); !ok {
		t.Error("the cleanup deleted the file at the target without deletes")
	}

	var trash struct{ Entries []struct{ ID int64 } }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/cleaned/trash", "", admin).json(t, &trash)
	if len(trash.Entries) != 1 {
		t.Fatalf("trash = %+v", trash)
	}
	mustDo(t, 200, "POST", a+"/api/v1/repositories/cleaned/trash/restore", fmt.Sprintf(`{"ids":[%d]}`, trash.Entries[0].ID), admin)
	waitExports(t, a, "cleaned", "the restore", drained)
	if got, _, ok := e.s3Object(t, "mirror/snapshots/old.bin"); !ok || !bytes.Equal(got, data) {
		t.Fatal("the restored file was not exported again")
	}
}

// tcpProxy forwards TCP connections to upstream; pause drops them and refuses new ones until resume.
type tcpProxy struct {
	ln     net.Listener
	paused atomic.Bool
	mu     sync.Mutex
	conns  []net.Conn
}

func newTCPProxy(t *testing.T, upstream string) *tcpProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if p.paused.Load() {
				_ = c.Close()
				continue
			}
			u, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			if p.paused.Load() { // accepted just before the pause
				p.mu.Unlock()
				_ = c.Close()
				_ = u.Close()
				continue
			}
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(u, c); _ = u.Close() }()
			go func() { _, _ = io.Copy(c, u); _ = c.Close() }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *tcpProxy) addr() string { return p.ln.Addr().String() }

func (p *tcpProxy) pause() {
	p.mu.Lock()
	p.paused.Store(true)
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

func (p *tcpProxy) resume() { p.paused.Store(false) }

// countingProxy forwards to an S3 or Azure endpoint, counting PUT requests per path; it can pretend to be down,
// and hold the first PUT requests until the client gives up.
type countingProxy struct {
	*httptest.Server
	down atomic.Bool
	// hold is how many more PUT requests to hang; held counts those hung so far, and let those whose client gave up.
	hold, held, let atomic.Int32
	mu              sync.Mutex
	put             map[string]int
}

func newCountingProxy(t *testing.T, upstream string) *countingProxy {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	p := &countingProxy{put: map[string]int{}}
	rp := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(u)
		r.Out.URL.Path, r.Out.URL.RawPath = r.In.URL.Path, r.In.URL.RawPath
		r.Out.Host = r.In.Host
	}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.down.Load() {
			// Read the body first: the Azure SDK rewinds it for a retry while net/http may still be sending it
			// after an early response (a data race in the SDK, not in Stashyard).
			_, _ = io.Copy(io.Discard, r.Body)
			http.Error(w, "down for the test", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPut && r.URL.Query().Get("uploadId") == "" {
			p.mu.Lock()
			p.put[r.URL.Path]++
			p.mu.Unlock()
			if p.hold.Add(-1) >= 0 {
				p.held.Add(1)
				_, _ = io.Copy(io.Discard, r.Body) // only then does the server notice the client going away
				<-r.Context().Done()
				p.let.Add(1)
				return
			}
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *countingProxy) puts(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.put[path]
}
