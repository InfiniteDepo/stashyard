// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// sumdbClient is the go command's checksum database client with fresh state (no known tree, no cached tiles), as
// a clean machine has, reaching the database only through base.
type sumdbClient struct {
	t      testing.TB
	base   string
	key    string
	mu     sync.Mutex
	latest []byte
}

func (c *sumdbClient) ReadRemote(p string) ([]byte, error) {
	resp, err := http.Get(c.base + p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("reading %s: %d %s", p, resp.StatusCode, bytes.TrimSpace(b))
	}
	return b, err
}

func (c *sumdbClient) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(c.key), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latest, nil
}

func (c *sumdbClient) WriteConfig(_ string, old, new []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !bytes.Equal(old, c.latest) {
		return sumdb.ErrWriteConflict
	}
	c.latest = new
	return nil
}

func (*sumdbClient) ReadCache(string) ([]byte, error) { return nil, fmt.Errorf("no cache") }
func (*sumdbClient) WriteCache(string, []byte)        {}
func (*sumdbClient) Log(string)                       {}
func (c *sumdbClient) SecurityError(msg string)       { c.t.Errorf("security error: %s", msg) }

func (c *sumdbClient) lookup(path string) error {
	_, err := sumdb.NewClient(c).Lookup(path, "v1.0.0")
	return err
}

// sumdbTiles answers a hash tile the tree does not have yet with a not-found, as the real database does, where
// sumdb's TestServer indexes past its stored hashes and panics (which net/http recovers, logging it).
type sumdbTiles struct {
	*sumdb.TestServer
	vkey string
}

func (s sumdbTiles) ReadTileData(ctx context.Context, t tlog.Tile) ([]byte, error) {
	signed, err := s.Signed(ctx)
	if err != nil {
		return nil, err
	}
	v, err := note.NewVerifier(s.vkey)
	if err != nil {
		return nil, err
	}
	n, err := note.Open(signed, note.VerifierList(v))
	if err != nil {
		return nil, err
	}
	tree, err := tlog.ParseTree([]byte(n.Text))
	if err != nil {
		return nil, err
	}
	w := int64(t.W)
	if w == 0 {
		w = 1 << t.H
	}
	if (t.N<<t.H+w)<<(t.H*t.L) > tree.N { // the tile's last hash covers records beyond the tree
		return nil, fs.ErrNotExist
	}
	return s.TestServer.ReadTileData(ctx, t)
}

// TestGoChecksumDatabaseOffline: with the upstream cut off, a clean go command verifies modules whose lookups a
// remote cached at different tree sizes. Each lookup carries the tree of its fetch; merging a smaller tree into a
// larger one needs tiles of the larger tree that no client may have asked for while online. The remote serves
// every lookup and /latest with one verified tree head instead, never moving it back, proves each record in it
// through its cache before serving it, and caches the tiles proving each head consistent with the previous one
// when it moves forward. A transient upstream failure while it moves the head, or a forged tree note, does not
// leave a client with a second tree.
func TestGoChecksumDatabaseOffline(t *testing.T) {
	ctx := context.Background()
	var cut atomic.Bool
	var refused atomic.Int32
	var stale sync.Map   // path -> an old answer, as a lagging replica of the database could give
	var failing sync.Map // path -> *atomic.Int32, requests still to fail
	var transient atomic.Int32
	var db http.Handler
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cut.Load() {
			refused.Add(1)
			http.Error(w, "cut off", http.StatusBadGateway)
			return
		}
		if left, ok := failing.Load(r.URL.Path); ok && left.(*atomic.Int32).Add(-1) >= 0 {
			transient.Add(1)
			http.Error(w, "try again", http.StatusBadGateway)
			return
		}
		if b, ok := stale.Load(r.URL.Path); ok {
			_, _ = w.Write(b.([]byte))
			return
		}
		db.ServeHTTP(w, r)
	}))
	defer up.Close()
	host := strings.TrimPrefix(up.URL, "http://")
	skey, vkey, err := note.GenerateKey(rand.Reader, host)
	if err != nil {
		t.Fatal(err)
	}
	ts := sumdb.NewTestServer(skey, func(path, vers string) ([]byte, error) {
		h := "h1:" + strings.Repeat("A", 43) + "="
		return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, vers, h, path, vers, h), nil
	})
	db = sumdb.NewServer(sumdbTiles{ts, vkey})
	n := 0
	grow := func(records int) { // records added by other users of the database
		for range records {
			if _, err := ts.Lookup(ctx, module.Version{Path: fmt.Sprintf("example.org/other/m%d", n), Version: "v1.0.0"}); err != nil {
				t.Fatal(err)
			}
			n++
		}
	}
	direct := func(p string) []byte { // the database's answer now
		rec := httptest.NewRecorder()
		db.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body)
		}
		return rec.Body.Bytes()
	}

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"go-sum","format":"go","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+
		`","fileHosts":["`+host+`"],"sumdbKeys":["`+vkey+`"],"metadataTTL":"1ms"}}`)
	mustDo(t, 400, http.MethodPost, a+"/api/v1/repositories", `{"name":"go-badkey","format":"go","kind":"remote",`+
		`"remote":{"url":"`+up.URL+`","sumdbKeys":["not a key"]}}`, admin)
	base := "/go/go-sum/sumdb/" + host
	client := func(node string) *sumdbClient { return &sumdbClient{t: t, base: node + base, key: vkey} }
	online := func(m string) { // as the go command, retried once
		t.Helper()
		if err := client(a).lookup(m); err != nil {
			if err := client(a).lookup(m); err != nil {
				t.Fatalf("%s: %v", m, err)
			}
		}
	}

	// A forged tree note (signed by another key under the database's name, for a huge tree) is never adopted.
	forgedSigner, _, err := note.GenerateKey(rand.Reader, host)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(forgedSigner)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := note.Sign(&note.Note{Text: string(tlog.FormatTree(tlog.Tree{N: 1 << 60}))}, signer)
	if err != nil {
		t.Fatal(err)
	}
	stale.Store("/latest", forged)
	if r := do(t, http.MethodGet, a+base+"/latest", nil, nil); r.code == http.StatusOK {
		t.Errorf("latest with a forged tree note = %d %q", r.code, r.body)
	}
	stale.Delete("/latest")

	// Online, each looked up by a clean client as the database grows. Record 250 of tree 251 (tile 0 partial),
	// record 600 of tree 601, record 1099 of tree 1100. Record 300 (example.org/e, tile 1) is only fetched
	// through the remote with plain HTTP, as when warming the cache, so no client proves it while online.
	grow(250)
	online("example.org/a")
	oldLatest := direct("/latest")
	grow(49)
	direct("/lookup/example.org/e@v1.0.0")
	grow(299)
	// Moving the head from tree 251 to 601 reads tile 0/002.p/89, which fails for a while.
	left := &atomic.Int32{}
	left.Store(4)
	failing.Store("/tile/8/0/002.p/89", left)
	online("example.org/b")
	grow(199)
	stale.Store("/lookup/example.org/c@v1.0.0", direct("/lookup/example.org/c@v1.0.0")) // record 800 of tree 801
	grow(298)
	online("example.org/d")
	// A lagging replica answers with older trees: record 800 still in tree 801, latest still 251.
	online("example.org/c")
	stale.Store("/latest", oldLatest)
	mustDo(t, 200, http.MethodGet, a+base+"/lookup/example.org/e@v1.0.0", "", nil)
	treeOf := func(r resp) int64 {
		t.Helper()
		i := bytes.Index(r.body, []byte("\n\n"))
		if i < 0 {
			t.Fatalf("not a signed tree: %q", r.body)
		}
		tree, err := tlog.ParseTree(r.body[:i+1])
		if err != nil {
			t.Fatalf("%v: %q", err, r.body)
		}
		return tree.N
	}
	time.Sleep(5 * time.Millisecond) // past the metadata TTL
	if got := treeOf(mustDo(t, 200, "GET", b+base+"/latest", "", nil)); got != 1100 {
		t.Errorf("latest with the upstream behind = tree %d, want 1100 (never back)", got)
	}

	// Cut off, past the TTL, on the other node: a clean client looks them all up, the newest first.
	cut.Store(true)
	time.Sleep(5 * time.Millisecond)
	c := client(b)
	for _, m := range []string{"example.org/d", "example.org/c", "example.org/b", "example.org/e", "example.org/a"} {
		if err := c.lookup(m); err != nil {
			t.Errorf("%s with the upstream cut off: %v", m, err)
		}
	}
	if got := treeOf(mustDo(t, 200, "GET", b+base+"/latest", "", nil)); got != 1100 {
		t.Errorf("latest with the upstream cut off = tree %d, want 1100", got)
	}
	if transient.Load() == 0 {
		t.Error("the transient upstream failure was not exercised")
	}
	if refused.Load() == 0 {
		t.Error("no upstream request was refused while cut off: the stale cache was not exercised")
	}
}
