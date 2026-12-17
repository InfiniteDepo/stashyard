// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

const token = "test-bootstrap-token"

// node is one running Stashyard process in the test.
type node struct {
	url string
	app *app.App
}

// cluster starts n nodes sharing one database and one storage directory, like an HA deployment.
func cluster(t testing.TB, n int) []*node {
	t.Helper()
	return clusterWith(t, n, nil)
}

// clusterWith is cluster with a hook to adjust each node's configuration.
func clusterWith(t testing.TB, n int, mod func(*config.Config)) []*node {
	t.Helper()
	dbURL := dbtest.URL(t)
	dataDir := filepath.Join(t.TempDir(), "data")
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	var nodes []*node
	for i := range n {
		cfg := config.Default()
		cfg.Node.ID = fmt.Sprintf("node-%c", 'a'+i)
		cfg.Database.URL = dbURL
		cfg.Database.MaxConns = 10
		cfg.Storage.Filesystem.Path = dataDir
		cfg.Auth.BootstrapToken = token
		cfg.Secrets.Key = key
		cfg.Server.ShutdownTimeout = 5 * time.Second
		cfg.Remote.StallTimeout = 2 * time.Second
		cfg.Vulnerabilities.OSV.URL = "" // tests import fixtures; never the network
		if mod != nil {
			mod(&cfg)
		}
		log := slog.New(slog.DiscardHandler)
		a, err := app.New(context.Background(), cfg, log)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx, ln) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("node shutdown: %v", err)
			}
		})
		nodes = append(nodes, &node{url: "http://" + ln.Addr().String(), app: a})
	}
	for _, nd := range nodes {
		<-nd.app.Bus.Ready()
	}
	return nodes
}

type resp struct {
	code int
	body []byte
	hdr  http.Header
}

func (r resp) json(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %q: %v", r.body, err)
	}
}

// testClient bounds every request of do: a server that hangs fails the test with the request named, instead of
// the whole package reaching go test's timeout.
var testClient = &http.Client{Timeout: 2 * time.Minute}

func do(t testing.TB, method, url string, body io.Reader, hdr map[string]string) resp {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := testClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s %s: reading the response: %v", method, url, err)
	}
	return resp{code: res.StatusCode, body: b, hdr: res.Header}
}

var admin = map[string]string{"Authorization": "Bearer " + token}

func createRepo(t testing.TB, base, body string) {
	t.Helper()
	r := do(t, "POST", base+"/api/v1/repositories", strings.NewReader(body), admin)
	if r.code != http.StatusCreated {
		t.Fatalf("create repo %s: %d %s", body, r.code, r.body)
	}
}

// TestCreatedOnOneNodeFoundOnAnother: a client told a repository was created on one node finds it on another at
// once, before that node has heard of the creation.
func TestCreatedOnOneNodeFoundOnAnother(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	// One whose notification never reaches node b (written to the database directly), while node b holds a set of
	// names read before it.
	mustDo(t, 404, "GET", b+"/api/v1/repositories/nothing-yet", "", admin) // node b reads its set of names
	if _, err := nodes[0].app.Pool.Exec(context.Background(), `INSERT INTO repositories (name, format, kind, description, config)
		VALUES ('unannounced', 'generic', 'local', '', '{}')`); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/unannounced", "", admin)
	// And through the API, one after the other, each looked up on the other node at once.
	for i := range 200 {
		name := fmt.Sprintf("made-%d", i)
		createRepo(t, a, `{"name":"`+name+`","format":"generic","kind":"local"}`)
		if r := do(t, "GET", b+"/api/v1/repositories/"+name, nil, admin); r.code != http.StatusOK {
			t.Fatalf("%s on the other node, right after it was created: %d %s", name, r.code, r.body)
		}
	}
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestHealthAndInfo(t *testing.T) {
	n := cluster(t, 1)[0]
	if r := do(t, "GET", n.url+"/readyz", nil, nil); r.code != 200 || !strings.Contains(string(r.body), `"database":"ok"`) ||
		!strings.Contains(string(r.body), `"storage":"ok"`) {
		t.Errorf("readyz = %d %s", r.code, r.body)
	}
	var info struct {
		Node          string
		SchemaVersion int
		Formats       []string
	}
	do(t, "GET", n.url+"/api/v1/system/info", nil, nil).json(t, &info)
	if info.Node != "node-a" || info.SchemaVersion < 1 || !slices.Contains(info.Formats, "generic") || !slices.Contains(info.Formats, "docker") {
		t.Errorf("info = %+v", info)
	}
	if r := do(t, "GET", n.url+"/api/v1/nope", nil, nil); r.code != 404 {
		t.Errorf("unknown API path = %d", r.code)
	}

	var apt struct {
		Name   string
		Upload struct {
			Kind, Prefix string
			Accept       []string
			Folder       struct{ Segments int }
		}
		Ecosystems []string
	}
	do(t, "GET", n.url+"/api/v1/formats/apt", nil, nil).json(t, &apt)
	if apt.Name != "apt" || apt.Upload.Kind != "path" || apt.Upload.Prefix != "upload" || apt.Upload.Folder.Segments != 2 ||
		!slices.Equal(apt.Upload.Accept, []string{".deb"}) || !slices.Equal(apt.Ecosystems, []string{"Debian", "Ubuntu"}) {
		t.Errorf("apt descriptor = %+v", apt)
	}
	var npm struct{ Upload struct{ Kind, Tool string } }
	do(t, "GET", n.url+"/api/v1/formats/npm", nil, nil).json(t, &npm)
	if npm.Upload.Kind != "client" || npm.Upload.Tool != "npm publish" {
		t.Errorf("npm descriptor = %+v", npm)
	}
	if r := do(t, "GET", n.url+"/api/v1/formats/nope", nil, nil); r.code != 404 {
		t.Errorf("unknown format = %d", r.code)
	}
}

func TestRepositoryAPI(t *testing.T) {
	n := cluster(t, 1)[0]
	body := `{"name":"files","format":"generic","kind":"local"}`
	if r := do(t, "POST", n.url+"/api/v1/repositories", strings.NewReader(body), nil); r.code != 401 {
		t.Errorf("anonymous create = %d", r.code)
	}
	if r := do(t, "POST", n.url+"/api/v1/repositories", strings.NewReader(body),
		map[string]string{"Authorization": "Bearer wrong"}); r.code != 401 {
		t.Errorf("wrong-token create = %d", r.code)
	}
	createRepo(t, n.url, body)
	if r := do(t, "POST", n.url+"/api/v1/repositories", strings.NewReader(body), admin); r.code != 409 {
		t.Errorf("duplicate = %d", r.code)
	}
	if r := do(t, "POST", n.url+"/api/v1/repositories", strings.NewReader(`{"name":"x","bogus":1}`), admin); r.code != 400 {
		t.Errorf("unknown field = %d %s", r.code, r.body)
	}
	if r := do(t, "POST", n.url+"/api/v1/repositories", strings.NewReader(`{"name":"x","format":"generic","kind":"cloud"}`), admin); r.code != 400 {
		t.Errorf("invalid kind = %d", r.code)
	}

	createRepo(t, n.url, `{"name":"proxy","format":"generic","kind":"remote",
		"remote":{"url":"https://files.example.org","username":"u","password":"pw"}}`)
	r := do(t, "GET", n.url+"/api/v1/repositories/proxy", nil, admin)
	if r.code != 200 || strings.Contains(string(r.body), `"pw"`) || !strings.Contains(string(r.body), `"passwordSet":true`) {
		t.Errorf("get remote = %d %s", r.code, r.body)
	}

	r = do(t, "PUT", n.url+"/api/v1/repositories/files", strings.NewReader(`{"description":"team files","local":{"allowOverwrite":true}}`), admin)
	if r.code != 200 || !strings.Contains(string(r.body), `"allowOverwrite":true`) {
		t.Errorf("update = %d %s", r.code, r.body)
	}
	if r := do(t, "PUT", n.url+"/api/v1/repositories/files", strings.NewReader(`{"name":"renamed"}`), admin); r.code != 400 {
		t.Errorf("rename = %d", r.code)
	}

	var list struct{ Repositories []struct{ Name string } }
	do(t, "GET", n.url+"/api/v1/repositories", nil, admin).json(t, &list)
	if len(list.Repositories) != 2 {
		t.Errorf("list = %+v", list)
	}
	if r := do(t, "DELETE", n.url+"/api/v1/repositories/files", nil, admin); r.code != 204 {
		t.Errorf("delete = %d", r.code)
	}
	if r := do(t, "GET", n.url+"/api/v1/repositories/files", nil, nil); r.code != 404 {
		t.Errorf("get deleted = %d", r.code)
	}
}

func TestLocalUploadDownload(t *testing.T) {
	n := cluster(t, 1)[0]
	createRepo(t, n.url, `{"name":"files","format":"generic","kind":"local","anonymousRead":true,"local":{"maxUploadSize":1000}}`)
	content := []byte("hello from a local repository")
	url := n.url + "/generic/files/docs/readme.txt"

	if r := do(t, "PUT", url, bytes.NewReader(content), nil); r.code != 401 {
		t.Errorf("anonymous upload = %d", r.code)
	}
	r := do(t, "PUT", url, bytes.NewReader(content), map[string]string{
		"Authorization": "Bearer " + token, "Content-Type": "text/plain", "X-Checksum-Sha256": sum(content)})
	if r.code != 201 {
		t.Fatalf("upload = %d %s", r.code, r.body)
	}
	if r := do(t, "PUT", url, strings.NewReader("other content"), admin); r.code != 409 {
		t.Errorf("overwrite without permission = %d", r.code)
	}
	if r := do(t, "PUT", url, bytes.NewReader(content), admin); r.code != 201 {
		t.Errorf("the same content again = %d", r.code) // a retried upload
	}
	if r := do(t, "PUT", n.url+"/generic/files/bad", strings.NewReader("x"), map[string]string{
		"Authorization": "Bearer " + token, "X-Checksum-Sha256": sum([]byte("y"))}); r.code != 400 {
		t.Errorf("checksum mismatch = %d", r.code)
	}
	for _, hdr := range []string{"X-Checksum-Sha1", "X-Checksum-Md5"} {
		if r := do(t, "PUT", n.url+"/generic/files/bad", strings.NewReader("x"), map[string]string{
			"Authorization": "Bearer " + token, hdr: "00"}); r.code != 400 || !strings.Contains(string(r.body), hdr) {
			t.Errorf("%s mismatch = %d %s", hdr, r.code, r.body)
		}
	}
	if r := do(t, "PUT", n.url+"/generic/files/good-sums", strings.NewReader("x"), map[string]string{
		"Authorization": "Bearer " + token, "X-Checksum-Sha1": "11F6AD8EC52A2984ABAAFD7C3B516503785C2072",
		"X-Checksum-Md5": "9dd4e461268c8034f5c8564e155c67a6"}); r.code != 201 {
		t.Errorf("matching sha1 and md5 = %d %s", r.code, r.body)
	}
	if r := do(t, "PUT", n.url+"/generic/files/big", bytes.NewReader(make([]byte, 2000)), admin); r.code != 413 {
		t.Errorf("too large = %d %s", r.code, r.body)
	}

	r = do(t, "GET", url, nil, nil)
	if r.code != 200 || !bytes.Equal(r.body, content) || r.hdr.Get("Content-Type") != "text/plain" ||
		r.hdr.Get("X-Checksum-Sha256") != sum(content) {
		t.Errorf("download = %d %q %v", r.code, r.body, r.hdr)
	}
	etag := r.hdr.Get("ETag")
	if r := do(t, "GET", url, nil, map[string]string{"If-None-Match": etag}); r.code != 304 {
		t.Errorf("conditional = %d", r.code)
	}
	if r := do(t, "GET", url, nil, map[string]string{"Range": "bytes=6-9"}); r.code != 206 || string(r.body) != "from" {
		t.Errorf("range = %d %q", r.code, r.body)
	}
	if r := do(t, "GET", url, nil, map[string]string{"Range": "bytes=999-"}); r.code != 416 {
		t.Errorf("bad range = %d", r.code)
	}
	if r := do(t, "HEAD", url, nil, nil); r.code != 200 || r.hdr.Get("Content-Length") != fmt.Sprint(len(content)) || len(r.body) != 0 {
		t.Errorf("head = %d %v", r.code, r.hdr)
	}
	if r := do(t, "GET", n.url+"/generic/files/missing", nil, nil); r.code != 404 {
		t.Errorf("missing = %d", r.code)
	}
	if r := do(t, "GET", n.url+"/generic/nope/x", nil, nil); r.code != 404 {
		t.Errorf("missing repo = %d", r.code)
	}

	var list struct {
		Artifacts []struct{ Path string }
	}
	do(t, "GET", n.url+"/api/v1/repositories/files/artifacts?prefix=docs/", nil, nil).json(t, &list)
	if len(list.Artifacts) != 1 || list.Artifacts[0].Path != "docs/readme.txt" {
		t.Errorf("artifact list = %+v", list)
	}

	if r := do(t, "DELETE", url, nil, nil); r.code != 401 {
		t.Errorf("anonymous delete = %d", r.code)
	}
	if r := do(t, "DELETE", url, nil, admin); r.code != 204 {
		t.Errorf("delete = %d", r.code)
	}
	if r := do(t, "GET", url, nil, nil); r.code != 404 {
		t.Errorf("after delete = %d", r.code)
	}
}

// TestReadAfterWriteAcrossNodes: an upload through node A is downloadable through node B as soon as it returns.
func TestReadAfterWriteAcrossNodes(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0], nodes[1]
	createRepo(t, a.url, `{"name":"files","format":"generic","kind":"local","anonymousRead":true}`)
	for i := range 20 {
		content := fmt.Appendf(nil, "artifact number %d", i)
		path := fmt.Sprintf("/generic/files/n/%d.bin", i)
		if r := do(t, "PUT", a.url+path, bytes.NewReader(content), admin); r.code != 201 {
			t.Fatalf("upload via A = %d %s", r.code, r.body)
		}
		if r := do(t, "GET", b.url+path, nil, nil); r.code != 200 || !bytes.Equal(r.body, content) {
			t.Fatalf("immediate read via B = %d %q", r.code, r.body)
		}
	}
	// A repository change on A is seen by B (cache invalidation).
	if r := do(t, "PUT", a.url+"/api/v1/repositories/files", strings.NewReader(`{"local":{"allowOverwrite":true}}`), admin); r.code != 200 {
		t.Fatal(r.code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r := do(t, "PUT", b.url+"/generic/files/n/0.bin", strings.NewReader("replaced"), admin); r.code == 201 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("node B never saw allowOverwrite enabled on node A")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// upstream is a fake upstream file server that counts requests per path.
type upstream struct {
	*httptest.Server
	mu    sync.Mutex
	hits  map[string]int
	files map[string][]byte
	auth  string
	delay time.Duration
}

func newUpstream(t testing.TB) *upstream {
	u := &upstream{hits: map[string]int{}, files: map[string][]byte{}}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u.auth != "" && r.Header.Get("Authorization") != u.auth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		u.mu.Lock()
		u.hits[r.URL.Path]++
		data, ok := u.files[r.URL.Path]
		u.mu.Unlock()
		time.Sleep(u.delay)
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		_, _ = w.Write(data)
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *upstream) count(p string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[p]
}

// TestColdFetchesDoNotExhaustPool: three times as many concurrent cold fetches of different paths as the pool has
// connections must all complete; work under the single-flight lock reuses the lock's connection.
func TestColdFetchesDoNotExhaustPool(t *testing.T) {
	n := cluster(t, 1)[0]
	up := newUpstream(t)
	up.delay = 200 * time.Millisecond
	for i := range 30 {
		up.files[fmt.Sprintf("/f%d", i)] = []byte(fmt.Sprintf("file %d", i))
	}
	createRepo(t, n.url, fmt.Sprintf(`{"name":"proxy","format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`, up.URL))

	client := &http.Client{Timeout: 20 * time.Second}
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() {
			res, err := client.Get(fmt.Sprintf("%s/generic/proxy/f%d", n.url, i))
			if err != nil {
				t.Errorf("fetch %d: %v", i, err)
				return
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("fetch %d: %d", i, res.StatusCode)
			}
		})
	}
	wg.Wait()
}

// TestRemoteCachesAndSingleFlight: 10 clients through two nodes fetch an uncached file; the upstream is contacted
// once, and later reads are served from cache even with the upstream gone.
func TestRemoteCachesAndSingleFlight(t *testing.T) {
	nodes := cluster(t, 2)
	up := newUpstream(t)
	up.delay = 300 * time.Millisecond
	payload := bytes.Repeat([]byte("layer"), 50000)
	up.files["/dist/pkg-1.0.tgz"] = payload
	up.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte("reader:upstream-pw"))

	createRepo(t, nodes[0].url, fmt.Sprintf(`{"name":"proxy","format":"generic","kind":"remote","anonymousRead":true,
		"remote":{"url":%q,"username":"reader","password":"upstream-pw","exclude":["**/*.exe"]}}`, up.URL))

	var wg sync.WaitGroup
	var failures atomic.Int32
	for i := range 10 {
		wg.Go(func() {
			r := do(t, "GET", nodes[i%2].url+"/generic/proxy/dist/pkg-1.0.tgz", nil, nil)
			if r.code != 200 || !bytes.Equal(r.body, payload) {
				failures.Add(1)
				t.Errorf("client %d: %d (%d bytes)", i, r.code, len(r.body))
			}
		})
	}
	wg.Wait()
	if failures.Load() == 0 {
		if n := up.count("/dist/pkg-1.0.tgz"); n != 1 {
			t.Errorf("upstream contacted %d times by 10 clients on 2 nodes, want 1", n)
		}
	}

	if r := do(t, "GET", nodes[0].url+"/generic/proxy/dist/missing.tgz", nil, nil); r.code != 404 {
		t.Errorf("upstream 404 = %d", r.code)
	}
	if r := do(t, "GET", nodes[0].url+"/generic/proxy/bin/tool.exe", nil, nil); r.code != 404 || up.count("/bin/tool.exe") != 0 {
		t.Errorf("excluded path = %d, upstream hits %d", r.code, up.count("/bin/tool.exe"))
	}
	if r := do(t, "PUT", nodes[0].url+"/generic/proxy/x", strings.NewReader("x"), admin); r.code != 405 {
		t.Errorf("upload to remote = %d", r.code)
	}

	// Upstream gone: cached content still served by both nodes; uncached content fails cleanly.
	up.Close()
	for _, nd := range nodes {
		if r := do(t, "GET", nd.url+"/generic/proxy/dist/pkg-1.0.tgz", nil, nil); r.code != 200 || !bytes.Equal(r.body, payload) {
			t.Errorf("cached read with upstream down = %d", r.code)
		}
	}
	if r := do(t, "GET", nodes[1].url+"/generic/proxy/dist/other.tgz", nil, nil); r.code != 502 {
		t.Errorf("uncached with upstream down = %d %s", r.code, r.body)
	}

	// Offline mode never contacts the upstream.
	if r := do(t, "PUT", nodes[0].url+"/api/v1/repositories/proxy",
		strings.NewReader(fmt.Sprintf(`{"anonymousRead":true,"remote":{"url":%q,"offline":true}}`, up.URL)), admin); r.code != 200 {
		t.Fatal(r.code)
	}
	// The other node learns of the change by a database notification: wait for it rather than for a fixed time,
	// which a loaded machine can outlast.
	code := 0
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if code = do(t, "GET", nodes[1].url+"/generic/proxy/dist/other.tgz", nil, nil).code; code == 404 {
			break
		}
	}
	if code != 404 {
		t.Errorf("offline uncached = %d", code)
	}
}

func TestVirtualRepository(t *testing.T) {
	n := cluster(t, 1)[0]
	up := newUpstream(t)
	up.files["/shared.txt"] = []byte("from upstream")
	up.files["/only-upstream.txt"] = []byte("upstream only")
	createRepo(t, n.url, `{"name":"team","format":"generic","kind":"local","anonymousRead":true}`)
	createRepo(t, n.url, fmt.Sprintf(`{"name":"proxy","format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`, up.URL))
	createRepo(t, n.url, `{"name":"all","format":"generic","kind":"virtual","anonymousRead":true,"virtual":{"members":["team","proxy"],"defaultDeploy":"team"}}`)
	createRepo(t, n.url, `{"name":"ro","format":"generic","kind":"virtual","anonymousRead":true,"virtual":{"members":["proxy"]}}`)

	if r := do(t, "PUT", n.url+"/generic/all/shared.txt", strings.NewReader("from local"), admin); r.code != 201 {
		t.Fatalf("deploy via virtual = %d %s", r.code, r.body)
	}
	if r := do(t, "GET", n.url+"/generic/team/shared.txt", nil, nil); string(r.body) != "from local" {
		t.Errorf("deploy target content = %q", r.body)
	}
	if r := do(t, "GET", n.url+"/generic/all/shared.txt", nil, nil); string(r.body) != "from local" {
		t.Errorf("virtual prefers first member: %q", r.body)
	}
	if r := do(t, "GET", n.url+"/generic/all/only-upstream.txt", nil, nil); string(r.body) != "upstream only" {
		t.Errorf("virtual falls through to remote: %d %q", r.code, r.body)
	}
	if r := do(t, "GET", n.url+"/generic/all/nowhere.txt", nil, nil); r.code != 404 {
		t.Errorf("virtual missing = %d", r.code)
	}
	if r := do(t, "PUT", n.url+"/generic/ro/x.txt", strings.NewReader("x"), admin); r.code != 405 {
		t.Errorf("deploy to read-only virtual = %d", r.code)
	}
	if r := do(t, "DELETE", n.url+"/generic/all/shared.txt", nil, admin); r.code != 405 {
		t.Errorf("delete via virtual = %d", r.code)
	}
	if r := do(t, "DELETE", n.url+"/api/v1/repositories/team", nil, admin); r.code != 409 {
		t.Errorf("delete member = %d", r.code)
	}
}

func TestGCJobAcrossCluster(t *testing.T) {
	nodes := cluster(t, 2)
	createRepo(t, nodes[0].url, `{"name":"files","format":"generic","kind":"local","anonymousRead":true}`)
	if r := do(t, "PUT", nodes[0].url+"/generic/files/a", strings.NewReader("garbage soon"), admin); r.code != 201 {
		t.Fatal(r.code)
	}
	if r := do(t, "DELETE", nodes[1].url+"/generic/files/a", nil, admin); r.code != 204 {
		t.Fatal(r.code)
	}
	// Make the blob old enough to collect.
	if _, err := nodes[0].app.Pool.Exec(context.Background(), "UPDATE blobs SET touched_at = now() - interval '2 days'"); err != nil {
		t.Fatal(err)
	}
	if r := do(t, "POST", nodes[1].url+"/api/v1/system/gc", nil, nil); r.code != 401 {
		t.Errorf("anonymous gc = %d", r.code)
	}
	if r := do(t, "POST", nodes[1].url+"/api/v1/system/gc", nil, admin); r.code != 202 {
		t.Fatalf("gc = %d %s", r.code, r.body)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		var n int
		if err := nodes[0].app.Pool.QueryRow(context.Background(), "SELECT count(*) FROM blobs").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("garbage collection did not remove the unreferenced blob")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
