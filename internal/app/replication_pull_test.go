// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // Maven checksums
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/formats/rpm/rpmtest"
	"github.com/infinitedepo/stashyard/internal/replication"
)

// replicaStatus is the part of GET /api/v1/replication/replicas/{name} the tests read.
type replicaStatus struct {
	State       string
	Cursor      int64
	LagEvents   int64
	LastError   string
	HomeWarning string
	Divergence  []struct {
		Path, Reason, HomeDigest string
	}
}

func getReplica(t *testing.T, base, name string) replicaStatus {
	t.Helper()
	var st replicaStatus
	mustDo(t, 200, "GET", base+"/api/v1/replication/replicas/"+name, "", admin).json(t, &st)
	return st
}

// waitUntil polls cond until it holds, failing the test with what last showed after the deadline.
func waitUntil(t *testing.T, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		ok, last := cond()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s: %s", what, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitBody waits until GET url answers want with body (or, for 404, anything).
func waitBody(t *testing.T, url string, want int, body string) {
	t.Helper()
	waitUntil(t, "GET "+url, func() (bool, string) {
		r := do(t, "GET", url, nil, admin)
		return r.code == want && (want != 200 || string(r.body) == body), fmt.Sprintf("%d %.200s", r.code, r.body)
	})
}

// corruptingProxy forwards to the home, and while corrupt is set flips a byte of every blob it serves.
func corruptingProxy(t *testing.T, home string) (*httptest.Server, *atomic.Bool) {
	t.Helper()
	target, _ := url.Parse(home)
	corrupt := &atomic.Bool{}
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.ModifyResponse = func(res *http.Response) error {
		if !corrupt.Load() || !strings.Contains(res.Request.URL.Path, "/blobs/") || res.StatusCode >= 300 {
			return nil
		}
		b, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			return err
		}
		if len(b) > 0 {
			b[0] ^= 0xff
		}
		res.Body = io.NopCloser(bytes.NewReader(b))
		return nil
	}
	srv := httptest.NewServer(rp)
	t.Cleanup(srv.Close)
	return srv, corrupt
}

// replicaSite starts a site with its own database and secrets key, pulling from homes over plain HTTP.
func replicaSite(t *testing.T) *node {
	t.Helper()
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("r", 32)))
	return clusterWith(t, 1, func(c *config.Config) {
		c.Secrets.Key = key
		c.Replication.AllowInsecureHTTP = true
		c.Replication.PullInterval = 100 * time.Millisecond
		c.Replication.MaxBackoff = 200 * time.Millisecond
		c.Replication.StallAfter = 2
	})[0]
}

// pairSites creates the peer at the home (which makes the link key) and a replication key, then the peer at the
// replica with the home's url (through via, when set), the key and the link key. It returns the link key.
func pairSites(t *testing.T, home, replica, via string) string {
	t.Helper()
	var p struct {
		LinkKey    string
		HasLinkKey bool
	}
	mustDo(t, 201, "POST", home+"/api/v1/replication/peers", `{"name":"dr"}`, admin).json(t, &p)
	if !p.HasLinkKey || len(p.LinkKey) != 44 {
		t.Fatalf("the home made no link key: %+v", p)
	}
	if r := mustDo(t, 200, "GET", home+"/api/v1/replication/peers/dr", "", admin); strings.Contains(string(r.body), p.LinkKey) {
		t.Fatal("the link key is shown again")
	}
	secret := replicationKey(t, home, "dr")
	if via == "" {
		via = home
	}
	in, _ := json.Marshal(map[string]string{"url": via, "key": secret, "linkKey": p.LinkKey})
	r := mustDo(t, 201, "PUT", replica+"/api/v1/replication/peers/home", string(in), admin)
	for _, s := range []string{secret, p.LinkKey} {
		if strings.Contains(string(r.body), s) {
			t.Fatalf("a secret is in the response: %s", r.body)
		}
	}
	return p.LinkKey
}

// TestReplicationPull runs a replica site against a home site, each with its own database and secrets key: backfill,
// live changes, deletes into the trash, refused writes, a local hold parking a change, the fingerprint check and
// automatic resync, and content that does not match its digest.
func TestReplicationPull(t *testing.T) {
	home := cluster(t, 1)[0]
	replica := replicaSite(t)
	proxy, corrupt := corruptingProxy(t, home.url)
	h, r := home.url, replica.url

	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"allowOverwrite":true,
		"replication":{"enabled":true,"peers":["dr"]}}}`)
	for _, f := range []string{"a.txt", "b.txt", "dir/c.txt", "skip/x.txt"} {
		mustDo(t, 201, "PUT", h+"/generic/files/"+f, "v1 "+f, admin)
	}
	// A node of an earlier release at the home, which does not write the feed: the replica shows and alerts on it.
	ctx := context.Background()
	if _, err := home.app.Pool.Exec(ctx, `INSERT INTO nodes (id, version, commit, started_at, features, features_build)
		VALUES ('node-old', 'v0.9.0', 'abc', now(), '{}', '')`); err != nil {
		t.Fatal(err)
	}
	linkKey := pairSites(t, h, r, proxy.URL)
	createRepo(t, r, `{"name":"mirror","format":"generic","kind":"local","local":{"replica":{"peer":"home",
		"repository":"files","exclude":["skip/**"]}}}`)

	// Backfill: the snapshot, then live.
	for _, f := range []string{"a.txt", "b.txt", "dir/c.txt"} {
		waitBody(t, r+"/generic/mirror/"+f, 200, "v1 "+f)
	}
	waitUntil(t, "live", func() (bool, string) {
		st := getReplica(t, r, "mirror")
		return st.State == "live", fmt.Sprintf("%+v", st)
	})
	mustDo(t, 404, "GET", r+"/generic/mirror/skip/x.txt", "", admin)
	if st := getReplica(t, r, "mirror"); !strings.Contains(st.HomeWarning, "node-old") {
		t.Errorf("the home's node without the feed is not shown: %+v", st)
	}
	if m := mustDo(t, 200, "GET", r+"/metrics", "", admin).body; !bytes.Contains(m, []byte(`stashyard_replication_home_nodes_without_feed{peer="home"} 1`)) {
		t.Error("no metric for the home's node without the feed")
	}
	if _, err := home.app.Pool.Exec(ctx, `DELETE FROM nodes WHERE id = 'node-old'`); err != nil {
		t.Fatal(err)
	}

	// Writes and deletes are refused, naming the home.
	for _, m := range []string{"PUT", "DELETE"} {
		res := do(t, m, r+"/generic/mirror/a.txt", strings.NewReader("local"), admin)
		if res.code != 403 || !strings.Contains(string(res.body), "files") || !strings.Contains(string(res.body), "home") {
			t.Errorf("%s on the replica = %d %s, want 403 naming the home", m, res.code, res.body)
		}
	}
	mustDo(t, 409, "POST", r+"/api/v1/repositories/mirror/cleanup/run", "", admin)

	// What shapes serving is the home's: the replica copies it, and an update there through the API or config as code
	// keeps it rather than undo the copy.
	type definition struct {
		Description string
		Local       struct {
			AllowOverwrite bool
			MaxUploadSize  int64
			Replica        *struct{ Peer, Repository string }
		}
	}
	mustDo(t, 200, "PUT", h+"/api/v1/repositories/files", `{"description":"the home's files","local":{"allowOverwrite":true,
		"maxUploadSize":1048576,"replication":{"enabled":true,"peers":["dr"]}}}`, admin)
	var def definition
	waitUntil(t, "the home's definition copied", func() (bool, string) {
		mustDo(t, 200, "GET", r+"/api/v1/repositories/mirror", "", admin).json(t, &def)
		return def.Description == "the home's files" && def.Local.MaxUploadSize == 1048576, fmt.Sprintf("%+v", def)
	})
	mustDo(t, 200, "PUT", r+"/api/v1/repositories/mirror", `{"description":"mine","local":{"replica":{"peer":"home",
		"repository":"files","exclude":["skip/**"]}}}`, admin)
	mustDo(t, 200, "POST", r+"/api/v1/system/apply", `repositories:
  - name: mirror
    format: generic
    kind: local
    description: declared here
    local:
      replica: {peer: home, repository: files, exclude: ["skip/**"]}
`, admin)
	mustDo(t, 200, "GET", r+"/api/v1/repositories/mirror", "", admin).json(t, &def)
	if def.Description != "the home's files" || !def.Local.AllowOverwrite || def.Local.MaxUploadSize != 1048576 ||
		def.Local.Replica == nil || def.Local.Replica.Repository != "files" {
		t.Errorf("an update at the replica changed what it copies from the home: %+v", def)
	}

	// Live: new content, an overwrite, a delete (into the trash).
	mustDo(t, 201, "PUT", h+"/generic/files/d.txt", "v1 d.txt", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "v2 a.txt", admin)
	mustDo(t, 204, "DELETE", h+"/generic/files/b.txt", "", admin)
	waitBody(t, r+"/generic/mirror/d.txt", 200, "v1 d.txt")
	waitBody(t, r+"/generic/mirror/a.txt", 200, "v2 a.txt")
	waitBody(t, r+"/generic/mirror/b.txt", 404, "")
	if tr := mustDo(t, 200, "GET", r+"/api/v1/repositories/mirror/trash", "", admin); !strings.Contains(string(tr.body), `"b.txt"`) {
		t.Errorf("the replicated delete is not in the trash: %s", tr.body)
	}

	// A hold placed at the replica parks the home's change as divergence; released and retried, it applies.
	mustDo(t, 200, "PUT", r+"/api/v1/repositories/mirror/legal-hold?path=a.txt", "", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "v3 a.txt", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/e.txt", "v1 e.txt", admin)
	waitBody(t, r+"/generic/mirror/e.txt", 200, "v1 e.txt") // the feed goes on past the parked change
	waitUntil(t, "the held change parked", func() (bool, string) {
		st := getReplica(t, r, "mirror")
		for _, d := range st.Divergence {
			if d.Path == "a.txt" && d.Reason == "held" && d.HomeDigest != "" {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%+v", st)
	})
	mustDo(t, 200, "GET", r+"/generic/mirror/a.txt", "", admin)
	if b := mustDo(t, 200, "GET", r+"/generic/mirror/a.txt", "", admin).body; string(b) != "v2 a.txt" {
		t.Errorf("the held artifact changed: %q", b)
	}
	mustDo(t, 200, "DELETE", r+"/api/v1/repositories/mirror/legal-hold?path=a.txt", "", admin)
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror/retry", "", admin)
	waitBody(t, r+"/generic/mirror/a.txt", 200, "v3 a.txt")

	// A hold the home placed is the home's: the replica holds the artifact too, and cannot release it.
	mustDo(t, 200, "PUT", h+"/api/v1/repositories/files/legal-hold?path=e.txt", "", admin)
	held := func() bool {
		var a struct{ LegalHold bool }
		mustDo(t, 200, "GET", r+"/api/v1/repositories/mirror/artifact?path=e.txt", "", admin).json(t, &a)
		return a.LegalHold
	}
	waitUntil(t, "the home's hold copied", func() (bool, string) { return held(), "not held" })
	if res := mustDo(t, 409, "DELETE", r+"/api/v1/repositories/mirror/legal-hold?path=e.txt", "", admin); !strings.Contains(string(res.body), "home") {
		t.Errorf("releasing the home's hold at the replica: %s", res.body)
	}
	if !held() {
		t.Error("the replica released the home's hold")
	}
	mustDo(t, 200, "DELETE", h+"/api/v1/repositories/files/legal-hold?path=e.txt", "", admin)
	waitUntil(t, "the home's release copied", func() (bool, string) { return !held(), "held" })

	// Content that does not match the digest the home named is never stored: it is parked and counted.
	corrupt.Store(true)
	mustDo(t, 201, "PUT", h+"/generic/files/f.txt", "v1 f.txt", admin)
	waitUntil(t, "the corrupt blob refused", func() (bool, string) {
		st := getReplica(t, r, "mirror")
		for _, d := range st.Divergence {
			if d.Path == "f.txt" && d.Reason == "digest_mismatch" {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%+v", st)
	})
	mustDo(t, 404, "GET", r+"/generic/mirror/f.txt", "", admin)
	if m := mustDo(t, 200, "GET", r+"/metrics", "", admin).body; !bytes.Contains(m, []byte("stashyard_replication_digest_mismatch_total")) {
		t.Error("no digest mismatch metric")
	}
	corrupt.Store(false)
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror/retry", "", admin)
	waitBody(t, r+"/generic/mirror/f.txt", 200, "v1 f.txt")

	// The replica sends the fingerprint of the last event it applied: a home holding another event at that seq (as
	// after a restore) refuses the cursor, and the replica resyncs from a snapshot by itself.
	if _, err := replica.app.Pool.Exec(ctx, `UPDATE replication_replicas SET last_fingerprint = '00000000000000000000000000000000/sha256:'||repeat('0', 64)`); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 201, "PUT", h+"/generic/files/g.txt", "v1 g.txt", admin)
	waitBody(t, r+"/generic/mirror/g.txt", 200, "v1 g.txt")
	waitUntil(t, "the resync audited", func() (bool, string) {
		a := mustDo(t, 200, "GET", r+"/api/v1/audit?action=replication.resync", "", admin)
		return bytes.Contains(a.body, []byte("cursor_mismatch")), string(a.body)
	})
	waitUntil(t, "live again", func() (bool, string) {
		st := getReplica(t, r, "mirror")
		return st.State == "live" && st.LastError == "", fmt.Sprintf("%+v", st)
	})
	for _, f := range []string{"a.txt", "d.txt", "e.txt", "f.txt", "g.txt"} {
		mustDo(t, 200, "GET", r+"/generic/mirror/"+f, "", admin)
	}

	// Neither site shows the link key, in responses or in its audit log.
	for _, u := range []string{h + "/api/v1/replication/status", r + "/api/v1/replication/status", h + "/api/v1/audit",
		r + "/api/v1/audit", r + "/api/v1/replication/peers"} {
		if b := mustDo(t, 200, "GET", u, "", admin).body; bytes.Contains(b, []byte(linkKey)) {
			t.Errorf("%s shows the link key", u)
		}
	}
}

// TestReplicationPullSigning: a replica signs its apk, apt and rpm indexes with its home's keys, byte for byte as the
// home does, though each site seals them with its own secrets key: they cross sealed with a key derived from the
// pair's link key. A rotation of the link key works with both keys held meanwhile; a link key the replica does not
// hold stalls it, cleanly, until it is entered.
func TestReplicationPullSigning(t *testing.T) {
	home := cluster(t, 1)[0]
	replica := replicaSite(t)
	h, r := home.url, replica.url
	repl := `"local":{"replication":{"enabled":true,"peers":["dr"]}}`
	createRepo(t, h, `{"name":"apks","format":"apk","kind":"local","anonymousRead":true,`+repl+`}`)
	createRepo(t, h, `{"name":"debs","format":"apt","kind":"local","anonymousRead":true,`+repl+`}`)
	createRepo(t, h, `{"name":"rpms","format":"rpm","kind":"local","anonymousRead":true,`+repl+`}`)
	pkg, _ := makeAPK("hello", "1.0-r0", "x86_64", "home")
	mustDo(t, 201, "PUT", h+"/apk/apks/v3.20/main/hello.apk", string(pkg), admin)
	mustDo(t, 201, "PUT", h+"/apt/debs/upload/stable/main/hello_1.0_amd64.deb", string(makeDeb(t, "hello", "1.0", "amd64", "home")), admin)
	mustDo(t, 201, "PUT", h+"/rpm/rpms/el9/hello.rpm", string(rpmtest.Package("hello", "1.0", "1", "x86_64", "home")), admin)
	// The indexes exist at the home before the replica copies its signing material.
	indexes := map[string][2]string{
		"apk":     {"/apk/apks/v3.20/main/x86_64/APKINDEX.tar.gz", "/apk/mirror-apks/v3.20/main/x86_64/APKINDEX.tar.gz"},
		"apk key": {"/apk/apks/keys/stashyard-apks.rsa.pub", "/apk/mirror-apks/keys/stashyard-apks.rsa.pub"},
		"apt":     {"/apt/debs/dists/stable/InRelease", "/apt/mirror-debs/dists/stable/InRelease"},
		"apt key": {"/apt/debs/key.asc", "/apt/mirror-debs/key.asc"},
		"rpm":     {"/rpm/rpms/repodata/repomd.xml.asc", "/rpm/mirror-rpms/repodata/repomd.xml.asc"},
	}
	for _, u := range indexes {
		mustDo(t, 200, "GET", h+u[0], "", nil)
	}
	linkKey := pairSites(t, h, r, "")
	for _, n := range []string{"apks", "debs", "rpms"} {
		f := map[string]string{"apks": "apk", "debs": "apt", "rpms": "rpm"}[n]
		createRepo(t, r, `{"name":"mirror-`+n+`","format":"`+f+`","kind":"local","anonymousRead":true,
			"local":{"replica":{"peer":"home","repository":"`+n+`"}}}`)
	}
	identical := func() {
		t.Helper()
		for name, u := range indexes {
			waitUntil(t, name+" identical", func() (bool, string) {
				a, b := do(t, "GET", h+u[0], nil, nil), do(t, "GET", r+u[1], nil, nil)
				return a.code == 200 && b.code == 200 && bytes.Equal(a.body, b.body),
					fmt.Sprintf("home %d, replica %d %.300s", a.code, b.code, b.body)
			})
		}
	}
	identical()
	live := func() {
		t.Helper()
		for _, n := range []string{"apks", "debs", "rpms"} {
			waitUntil(t, n+" live", func() (bool, string) {
				st := getReplica(t, r, "mirror-"+n)
				return st.State == "live" && st.LastError == "", fmt.Sprintf("%+v", st)
			})
		}
	}
	live()
	resync := func() {
		t.Helper()
		for _, n := range []string{"apks", "debs", "rpms"} {
			mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror-"+n+"/resync", "", admin)
		}
	}
	type linkResult struct {
		Change, LinkKey string
		Peer            struct{ HasLinkKey, LinkKeyRotating bool }
	}

	// Rotation: the home makes the next key and keeps sealing with the current one; the replica takes the next key,
	// then the home finishes, and the replica moves to the new key by itself.
	var rot linkResult
	mustDo(t, 200, "POST", h+"/api/v1/replication/peers/dr/link-key", "", admin).json(t, &rot)
	if rot.Change != "next" || rot.LinkKey == "" || rot.LinkKey == linkKey || !rot.Peer.LinkKeyRotating {
		t.Fatalf("rotate = %+v", rot)
	}
	var set linkResult
	mustDo(t, 200, "POST", r+"/api/v1/replication/peers/home/link-key", `{"linkKey":"`+rot.LinkKey+`"}`, admin).json(t, &set)
	if set.Change != "next" || set.LinkKey != "" || !set.Peer.LinkKeyRotating {
		t.Fatalf("set = %+v", set)
	}
	resync()
	live()
	mustDo(t, 200, "POST", h+"/api/v1/replication/peers/dr/link-key/finish", "", admin)
	resync()
	live()
	identical()
	waitUntil(t, "the replica's rotation finished", func() (bool, string) {
		var p struct{ HasLinkKey, LinkKeyRotating bool }
		mustDo(t, 200, "GET", r+"/api/v1/replication/peers/home", "", admin).json(t, &p)
		return p.HasLinkKey && !p.LinkKeyRotating, fmt.Sprintf("%+v", p)
	})

	// A link key the replica does not hold: it stalls with the reason, and goes on once the key is entered.
	var lost linkResult
	mustDo(t, 200, "POST", h+"/api/v1/replication/peers/dr/link-key", "", admin).json(t, &lost)
	mustDo(t, 200, "POST", h+"/api/v1/replication/peers/dr/link-key/finish", "", admin)
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror-apks/resync", "", admin)
	waitUntil(t, "stalled on the link key", func() (bool, string) {
		st := getReplica(t, r, "mirror-apks")
		return st.State == "stalled" && strings.Contains(st.LastError, "link key"), fmt.Sprintf("%+v", st)
	})
	if m := mustDo(t, 200, "GET", r+"/metrics", "", admin).body; !bytes.Contains(m, []byte(`stashyard_replication_link_key_failures_total{peer="home"}`)) {
		t.Error("no link key failure metric")
	}
	mustDo(t, 200, "GET", r+"/apk/mirror-apks/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil) // still serving
	mustDo(t, 200, "POST", r+"/api/v1/replication/peers/home/link-key", `{"linkKey":"`+lost.LinkKey+`"}`, admin)
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror-apks/retry", "", admin)
	resync()
	live()
	identical()

	for _, u := range []string{h + "/api/v1/audit", r + "/api/v1/audit", h + "/api/v1/replication/peers/dr",
		r + "/api/v1/replication/peers/home", r + "/api/v1/replication/status"} {
		b := mustDo(t, 200, "GET", u, "", admin).body
		for _, k := range []string{linkKey, rot.LinkKey, lost.LinkKey} {
			if bytes.Contains(b, []byte(k)) {
				t.Errorf("%s shows a link key", u)
			}
		}
	}
	a := mustDo(t, 200, "GET", h+"/api/v1/audit?action=replication.link_key", "", admin).body
	for _, act := range []string{"replication.link_key.create", "replication.link_key.rotate", "replication.link_key.finish"} {
		if !bytes.Contains(a, []byte(act)) {
			t.Errorf("the home's audit log has no %s: %s", act, a)
		}
	}
}

// TestReplicationPullKeyAfterBackfill: a signing key the home makes after the replica's backfill (an empty repository's
// first index) reaches the replica through the feed, so its indexes stay byte for byte the home's.
func TestReplicationPullKeyAfterBackfill(t *testing.T) {
	home := cluster(t, 1)[0]
	replica := replicaSite(t)
	h, r := home.url, replica.url
	repl := `"local":{"replication":{"enabled":true,"peers":["dr"]}}`
	createRepo(t, h, `{"name":"apks","format":"apk","kind":"local","anonymousRead":true,`+repl+`}`)
	createRepo(t, h, `{"name":"debs","format":"apt","kind":"local","anonymousRead":true,`+repl+`}`)
	pairSites(t, h, r, "")
	for n, f := range map[string]string{"apks": "apk", "debs": "apt"} {
		createRepo(t, r, `{"name":"mirror-`+n+`","format":"`+f+`","kind":"local","anonymousRead":true,
			"local":{"replica":{"peer":"home","repository":"`+n+`"}}}`)
		waitUntil(t, n+" live", func() (bool, string) {
			st := getReplica(t, r, "mirror-"+n)
			return st.State == "live" && st.LastError == "", fmt.Sprintf("%+v", st)
		})
	}

	pkg, _ := makeAPK("hello", "1.0-r0", "x86_64", "home")
	mustDo(t, 201, "PUT", h+"/apk/apks/v3.20/main/hello.apk", string(pkg), admin)
	mustDo(t, 201, "PUT", h+"/apt/debs/upload/stable/main/hello_1.0_amd64.deb",
		string(makeDeb(t, "hello", "1.0", "amd64", "home")), admin)
	for _, u := range [][2]string{
		{"/apk/apks/keys/stashyard-apks.rsa.pub", "/apk/mirror-apks/keys/stashyard-apks.rsa.pub"},
		{"/apk/apks/v3.20/main/x86_64/APKINDEX.tar.gz", "/apk/mirror-apks/v3.20/main/x86_64/APKINDEX.tar.gz"},
		{"/apt/debs/key.asc", "/apt/mirror-debs/key.asc"},
		{"/apt/debs/dists/stable/InRelease", "/apt/mirror-debs/dists/stable/InRelease"},
	} {
		mustDo(t, 200, "GET", h+u[0], "", nil)
		waitUntil(t, u[1]+" identical", func() (bool, string) {
			a, b := do(t, "GET", h+u[0], nil, nil), do(t, "GET", r+u[1], nil, nil)
			return a.code == 200 && b.code == 200 && bytes.Equal(a.body, b.body),
				fmt.Sprintf("home %d, replica %d %.300s", a.code, b.code, b.body)
		})
	}
}

// TestReplicaDownloadsRecordNothing: what a download derives from a stored artifact (an apt package's URL, Maven
// checksums) is recorded at the home, never at a replica, whose artifacts replication alone writes.
func TestReplicaDownloadsRecordNothing(t *testing.T) {
	ctx := context.Background()
	home := cluster(t, 1)[0]
	replica := replicaSite(t)
	h, r := home.url, replica.url
	repl := `"local":{"replication":{"enabled":true,"peers":["dr"]}}`
	createRepo(t, h, `{"name":"debs","format":"apt","kind":"local","anonymousRead":true,`+repl+`}`)
	createRepo(t, h, `{"name":"jars","format":"maven","kind":"local","anonymousRead":true,`+repl+`}`)
	mustDo(t, 201, "PUT", h+"/apt/debs/upload/stable/main/hello_1.0_amd64.deb",
		string(makeDeb(t, "hello", "1.0", "amd64", "home")), admin)
	const jar = "org/example/lib/1.0/lib-1.0.jar"
	mustDo(t, 201, "PUT", h+"/maven/jars/"+jar, "the jar", admin)
	pairSites(t, h, r, "")
	for n, f := range map[string]string{"debs": "apt", "jars": "maven"} {
		createRepo(t, r, `{"name":"mirror-`+n+`","format":"`+f+`","kind":"local","anonymousRead":true,
			"local":{"replica":{"peer":"home","repository":"`+n+`"}}}`)
		waitUntil(t, n+" live", func() (bool, string) {
			st := getReplica(t, r, "mirror-"+n)
			return st.State == "live" && st.LastError == "" && st.LagEvents == 0, fmt.Sprintf("%+v", st)
		})
	}
	var deb string
	if err := replica.app.Pool.QueryRow(ctx, `SELECT a.path FROM artifacts a JOIN repositories r ON r.id = a.repository_id
		WHERE r.name = 'mirror-debs' AND a.path LIKE '%.deb'`).Scan(&deb); err != nil {
		t.Fatal(err)
	}
	// As stored before the package URL or the checksums were recorded with an artifact.
	for _, q := range []string{
		`UPDATE artifacts SET purl = NULL WHERE path = $1`,
		`UPDATE artifacts SET metadata = metadata - 'md5' - 'sha1' - 'sha512' WHERE path = $1`,
	} {
		for _, p := range []string{deb, jar} {
			if _, err := replica.app.Pool.Exec(ctx, q, p); err != nil {
				t.Fatal(err)
			}
		}
	}
	mustDo(t, 200, "GET", r+"/apt/mirror-debs/"+deb, "", nil)
	sum := sha1.Sum([]byte("the jar")) //nolint:gosec // Maven's checksum
	if b := mustDo(t, 200, "GET", r+"/maven/mirror-jars/"+jar+".sha1", "", nil).body; string(b) != hex.EncodeToString(sum[:]) {
		t.Errorf("sha1 at the replica = %q", b)
	}
	var purl *string
	var sums int
	if err := replica.app.Pool.QueryRow(ctx, `SELECT (SELECT purl FROM artifacts WHERE path = $1),
		(SELECT count(*) FROM artifacts WHERE path = $2 AND metadata ? 'sha1')::int`, deb, jar).Scan(&purl, &sums); err != nil {
		t.Fatal(err)
	}
	if purl != nil || sums != 0 {
		t.Errorf("a download at the replica wrote its artifacts: purl recorded %v, checksums recorded %d", purl != nil, sums)
	}
	// At the home, the same downloads record what they derive.
	if _, err := home.app.Pool.Exec(ctx, `UPDATE artifacts SET purl = NULL WHERE path = $1`, deb); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 200, "GET", h+"/apt/debs/"+deb, "", nil)
	if err := home.app.Pool.QueryRow(ctx, `SELECT purl FROM artifacts WHERE path = $1`, deb).Scan(&purl); err != nil {
		t.Fatal(err)
	}
	if purl == nil {
		t.Error("the home recorded no package URL")
	}
}

// TestReplicaRefusesEveryWrite: a replica of each format refuses its uploads, publishes and pushes (formatWritePaths)
// with 403 naming the home, even to an admin, and a build promotion into a replica is refused too.
func TestReplicaRefusesEveryWrite(t *testing.T) {
	n := clusterWith(t, 1, func(c *config.Config) {
		c.Replication.PullInterval = time.Hour // nothing answers at the url
	})[0]
	a := n.url
	link := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("l", 32)))
	mustDo(t, 201, "PUT", a+"/api/v1/replication/peers/home", `{"url":"https://registry.example.org",
		"key":"syr_`+strings.Repeat("A", 40)+`","linkKey":"`+link+`"}`, admin)
	refused := func(what string, res resp) {
		t.Helper()
		if res.code != 403 || !strings.Contains(string(res.body), "replica") || !strings.Contains(string(res.body), "home") {
			t.Errorf("%s = %d %.300s, want 403 naming the home", what, res.code, res.body)
		}
	}
	for _, f := range format.All() {
		name := "r-" + f.Name()
		createRepo(t, a, `{"name":"`+name+`","format":"`+f.Name()+`","kind":"local",
			"local":{"replica":{"peer":"home","repository":"`+f.Name()+`"}}}`)
		writes, ok := formatWritePaths[f.Name()]
		if !ok {
			t.Errorf("format %s has no row in formatWritePaths", f.Name())
		}
		for _, w := range writes {
			path := strings.ReplaceAll(w.path, "{r}", name)
			refused(f.Name()+": "+w.method+" "+path, do(t, w.method, a+path, strings.NewReader(w.body), admin))
		}
	}
	for _, need := range []string{"docker", "npm", "maven", "pypi"} {
		if _, ok := format.Lookup(need); !ok {
			t.Errorf("no %s format to check", need)
		}
	}

	// A build promotion into a replica: refused, and nothing is copied.
	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local"}`)
	mustDo(t, 201, "PUT", a+"/generic/libs/app/1/app.jar", "jar", admin)
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"app","number":"1","close":true,
		"artifacts":[{"repository":"libs","path":"app/1/app.jar"}]}`, admin)
	for _, body := range []string{`{"target":"r-generic","status":"staged"}`, `{"target":"r-generic","status":"staged","mode":"move"}`} {
		refused("promote "+body, do(t, "POST", a+"/api/v1/builds/app/1/promote", strings.NewReader(body), admin))
	}
	mustDo(t, 404, "GET", a+"/generic/r-generic/app/1/app.jar", "", admin)
	mustDo(t, 200, "GET", a+"/generic/libs/app/1/app.jar", "", admin)
}

// TestReplicationFeedChecks: the home refuses a snapshot or feed page of another feed (410 feed_changed), so a
// backfill stops at once when the feed restarts, and a cursor whose last event's fingerprint differs from the event
// it holds at that seq (410 cursor_mismatch), as after a restore that kept the server's identity.
func TestReplicationFeedChecks(t *testing.T) {
	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"files","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	mustDo(t, 201, "PUT", a+"/generic/files/a.txt", "content", admin)
	key := replicationKey(t, a, "dr")
	var snap struct {
		FeedID string
		Head   int64
	}
	mustDo(t, 200, "GET", a+"/api/replication/v1/repositories/files/snapshot", "", bearerOf(key)).json(t, &snap)
	other := "00000000-0000-4000-8000-000000000000"
	base := a + "/api/replication/v1/repositories/files"
	for _, u := range []string{base + "/snapshot?feedId=" + other, fmt.Sprintf("%s/feed?after=%d&feedId=%s", base, snap.Head, other)} {
		if r := mustDo(t, 410, "GET", u, "", bearerOf(key)); !strings.Contains(string(r.body), `"feed_changed"`) {
			t.Errorf("%s: %s", u, r.body)
		}
	}
	mustDo(t, 200, "GET", base+"/snapshot?feedId="+snap.FeedID, "", bearerOf(key))

	mustDo(t, 201, "PUT", a+"/generic/files/b.txt", "more", admin)
	seq, next := waitFeed(t, a, key, "files", snap.Head, "artifact.put", "b.txt")
	var art struct{ Digest string }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/files/artifact?path=b.txt", "", admin).json(t, &art)
	right := replication.Fingerprint("b.txt", art.Digest)
	wrong := replication.Fingerprint("a.txt", art.Digest)
	page := func(fp string) string {
		return fmt.Sprintf("%s/feed?after=%d&feedId=%s&last=%d&fingerprint=%s", base, next, snap.FeedID, seq, url.QueryEscape(fp))
	}
	mustDo(t, 200, "GET", page(right), "", bearerOf(key))
	if r := mustDo(t, 410, "GET", page(wrong), "", bearerOf(key)); !strings.Contains(string(r.body), `"cursor_mismatch"`) {
		t.Errorf("wrong fingerprint: %s", r.body)
	}
}

// TestReplicationPeersAsCode: configuration as code declares a peer with its connection and link key; files and Key
// Vault references are read only from the server's own apply file, never for a document sent to the API.
func TestReplicationPeersAsCode(t *testing.T) {
	dir := t.TempDir()
	secret, link := "syr_"+strings.Repeat("A", 40), base64.StdEncoding.EncodeToString([]byte(strings.Repeat("l", 32)))
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keyFile, linkFile := write("key", secret+"\n"), write("link", link+"\n")
	doc := write("apply.yaml", fmt.Sprintf(`replicationPeers:
  - name: home
    description: the home site
    url: https://registry.example.org
    keyFile: %s
    linkKeyFile: %s
repositories:
  - name: mirror
    format: generic
    kind: local
    local:
      replica: {peer: home, repository: files}
`, keyFile, linkFile))
	n := clusterWith(t, 1, func(c *config.Config) {
		c.Apply.File = doc
		c.Replication.PullInterval = time.Hour // nothing answers at the url
	})[0]
	var p struct {
		Description, URL   string
		HasKey, HasLinkKey bool
		LinkKeyRotating    bool
		Replicas           []string
	}
	mustDo(t, 200, "GET", n.url+"/api/v1/replication/peers/home", "", admin).json(t, &p)
	if p.Description != "the home site" || p.URL != "https://registry.example.org" || !p.HasKey || !p.HasLinkKey ||
		p.LinkKeyRotating || len(p.Replicas) != 1 || p.Replicas[0] != "mirror" {
		t.Errorf("peer = %+v", p)
	}
	a := mustDo(t, 200, "GET", n.url+"/api/v1/audit?action=replication", "", admin).body
	for _, act := range []string{"replication.peer.create", "replication.link_key.create"} {
		if !bytes.Contains(a, []byte(act)) {
			t.Errorf("no %s in the audit log: %s", act, a)
		}
	}
	if bytes.Contains(a, []byte(secret)) || bytes.Contains(a, []byte(link)) {
		t.Error("the audit log shows a secret")
	}

	// Through the API: no files or references; inline values work, and a new link key is the next one.
	for _, field := range []string{"keyFile: " + keyFile, "linkKeyFile: " + linkFile,
		"key: keyvault:https://vault.example.org/secrets/key"} {
		body := "replicationPeers:\n  - name: home\n    url: https://registry.example.org\n    " + field + "\n"
		if r := mustDo(t, 400, "POST", n.url+"/api/v1/system/apply", body, admin); !strings.Contains(string(r.body), "apply file") {
			t.Errorf("%s: %s", field, r.body)
		}
	}
	next := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("n", 32)))
	mustDo(t, 200, "POST", n.url+"/api/v1/system/apply", "replicationPeers:\n  - name: home\n    url: https://registry.example.org\n    linkKey: "+next+"\n", admin)
	mustDo(t, 200, "GET", n.url+"/api/v1/replication/peers/home", "", admin).json(t, &p)
	if !p.HasKey || !p.HasLinkKey || !p.LinkKeyRotating {
		t.Errorf("after the API apply: %+v", p)
	}
}
