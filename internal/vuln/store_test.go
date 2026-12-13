// SPDX-License-Identifier: Apache-2.0

package vuln_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
	"github.com/jackc/pgx/v5/pgxpool"
)

// osv builds an OSV record for fixtures.
func osv(id string, aliases []string, ecosystem, name, severity string, events ...map[string]string) map[string]any {
	return map[string]any{
		"id": id, "modified": "2026-11-01T00:00:00Z", "published": "2026-10-01T00:00:00Z", "aliases": aliases,
		"summary": "Problem in " + name, "database_specific": map[string]any{"severity": severity},
		"references": []map[string]string{{"type": "ADVISORY", "url": "https://example.org/" + id}, {"type": "WEB", "url": "ftp://x"}},
		"affected": []map[string]any{{
			"package": map[string]string{"ecosystem": ecosystem, "name": name},
			"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": events}},
		}},
	}
}

// zipOf writes records into an OSV export zip.
func zipOf(t *testing.T, records ...map[string]any) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, r := range records {
		w, err := zw.Create(r["id"].(string) + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(w).Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func npmFixture(t *testing.T) []byte {
	lodash := osv("GHSA-35jh-r3h4-6jhm", []string{"CVE-2021-23337"}, "npm", "lodash", "HIGH",
		map[string]string{"introduced": "0"}, map[string]string{"fixed": "4.17.21"})
	// A multi-ecosystem advisory: only the npm part belongs to the npm feed.
	multi := osv("GHSA-mult-ieco-syst", nil, "npm", "left-pad", "CRITICAL", map[string]string{"introduced": "1.0.0"})
	multi["affected"] = append(multi["affected"].([]map[string]any), map[string]any{
		"package": map[string]string{"ecosystem": "Maven", "name": "org.example:left-pad"},
		"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}}}},
	})
	withdrawn := osv("GHSA-with-draw-n000", nil, "npm", "lodash", "CRITICAL", map[string]string{"introduced": "0"})
	withdrawn["withdrawn"] = "2026-11-02T00:00:00Z"
	return zipOf(t, lodash, multi, withdrawn)
}

func findings(t *testing.T, g *vuln.Gate, purl string) []vuln.Finding {
	t.Helper()
	pkg, err := vuln.ParsePURL(purl)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := g.Findings(context.Background(), pkg)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestImportAndQuery(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	g := vuln.NewGate(st, nil, vuln.Options{})
	data := npmFixture(t)
	n, err := st.ImportZip(ctx, "npm", bytes.NewReader(data), int64(len(data)), "etag-1")
	if err != nil || n != 2 {
		t.Fatalf("import = %d, %v", n, err)
	}
	fs := findings(t, g, "pkg:npm/lodash@4.17.20")
	if len(fs) != 1 || fs[0].ID != "CVE-2021-23337" || fs[0].Severity != vuln.High || fs[0].Fixed[0] != "4.17.21" ||
		len(fs[0].Refs) != 1 {
		t.Fatalf("lodash findings = %+v", fs)
	}
	if fs := findings(t, g, "pkg:npm/lodash@4.17.21"); len(fs) != 0 {
		t.Errorf("fixed version = %+v", fs)
	}
	if fs := findings(t, g, "pkg:maven/org.example/left-pad@1.0"); len(fs) != 0 {
		t.Errorf("Maven entry imported from the npm feed: %+v", fs)
	}
	adv, err := st.GetAdvisory(ctx, "CVE-2021-23337")
	if err != nil || adv.ID != "GHSA-35jh-r3h4-6jhm" || len(adv.Affected) != 1 || adv.Published == nil {
		t.Fatalf("advisory by alias = %+v, %v", adv, err)
	}
	if _, err := st.GetAdvisory(ctx, "GHSA-with-draw-n000"); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("withdrawn advisory stored: %v", err)
	}
	gen1, _ := st.Generation(ctx)

	// A new export replaces the feed: the lodash advisory is gone, a new one appears.
	next := zipOf(t, osv("GHSA-new0-0000-0000", nil, "npm", "minimist", "CRITICAL",
		map[string]string{"introduced": "0"}, map[string]string{"fixed": "1.2.6"}))
	if _, err := st.ImportZip(ctx, "npm", bytes.NewReader(next), int64(len(next)), "etag-2"); err != nil {
		t.Fatal(err)
	}
	if gen2, _ := st.Generation(ctx); gen2 != gen1+1 {
		t.Errorf("generation %d -> %d", gen1, gen2)
	}
	// Without a notify bus the cache is per gate: use a fresh one.
	g = vuln.NewGate(st, nil, vuln.Options{})
	if fs := findings(t, g, "pkg:npm/lodash@4.17.20"); len(fs) != 0 {
		t.Errorf("replaced feed still matches: %+v", fs)
	}
	if fs := findings(t, g, "pkg:npm/minimist@1.2.5"); len(fs) != 1 || fs[0].Severity != vuln.Critical {
		t.Errorf("minimist = %+v", fs)
	}
	feeds, err := st.Feeds(ctx)
	if err != nil || len(feeds) != 1 || feeds[0].Name != "npm" || feeds[0].Advisories != 1 || feeds[0].RefreshedAt == nil {
		t.Errorf("feeds = %+v, %v", feeds, err)
	}

	// Garbage is refused and changes nothing.
	for _, bad := range [][]byte{[]byte("not a zip"), zipOf(t, map[string]any{"id": "", "x": 1})} {
		if _, err := st.ImportZip(ctx, "npm", bytes.NewReader(bad), int64(len(bad)), "x"); !errors.Is(err, vuln.ErrInvalidFeed) {
			t.Errorf("bad export: %v", err)
		}
	}
	if _, err := st.ImportUpload(ctx, "../etc", bytes.NewReader(next), 1<<20); !errors.Is(err, vuln.ErrInvalid) {
		t.Errorf("bad feed name: %v", err)
	}
	if _, err := st.ImportUpload(ctx, "npm", bytes.NewReader(next), 10); !errors.Is(err, vuln.ErrInvalidFeed) {
		t.Errorf("oversized upload: %v", err)
	}
	if n, err := st.ImportUpload(ctx, "PyPI", bytes.NewReader(zipOf(t)), 1<<20); err != nil || n != 0 {
		t.Errorf("empty export: %d %v", n, err)
	}
	// Another ecosystem's export is refused instead of emptying the feed.
	maven := zipOf(t, osv("GHSA-mvn0-0000-0000", nil, "Maven", "org.example:lib", "HIGH", map[string]string{"introduced": "0"}))
	if _, err := st.ImportZip(ctx, "npm", bytes.NewReader(maven), int64(len(maven)), "x"); !errors.Is(err, vuln.ErrInvalidFeed) {
		t.Errorf("wrong ecosystem export: %v", err)
	}
	if fs := findings(t, vuln.NewGate(st, nil, vuln.Options{}), "pkg:npm/minimist@1.2.5"); len(fs) != 1 {
		t.Errorf("feed changed by a refused export: %+v", fs)
	}
}

// A distribution advisory's "upstream" list names related CVEs, not aliases: findings are not merged on it.
func TestUpstreamIsNotAnAlias(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	dsa := osv("DSA-5000-1", nil, "Debian:12", "openssl", "", map[string]string{"introduced": "0"},
		map[string]string{"fixed": "3.0.15-1"})
	dsa["upstream"] = []string{"CVE-2024-0001", "CVE-2024-0002"}
	critical := osv("CVE-2024-0001", nil, "Debian:12", "openssl", "CRITICAL", map[string]string{"introduced": "0"},
		map[string]string{"fixed": "3.0.15-1"})
	low := osv("CVE-2024-0002", nil, "Debian:12", "openssl", "LOW", map[string]string{"introduced": "0"},
		map[string]string{"fixed": "3.0.15-1"})
	data := zipOf(t, dsa, critical, low)
	if _, err := st.ImportZip(ctx, "Debian", bytes.NewReader(data), int64(len(data)), "e"); err != nil {
		t.Fatal(err)
	}
	fs := findings(t, vuln.NewGate(st, nil, vuln.Options{}), "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12")
	if len(fs) != 3 {
		t.Fatalf("findings = %+v, want DSA and both CVEs separately", fs)
	}
}

func TestRefreshHTTPAndDirectory(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	data := npmFixture(t)
	var gets, notModified atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/all.zip":
			gets.Add(1)
			if r.Header.Get("If-None-Match") == `"v1"` {
				notModified.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write(data)
		case "/Rocky%20Linux/all.zip", "/Rocky Linux/all.zip":
			_, _ = w.Write(zipOf(t))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	opts := vuln.FeedOptions{URL: srv.URL + "/", Feeds: []string{"npm", "Rocky Linux", "Missing"}}
	changed, err := st.Refresh(ctx, opts)
	if !changed || err == nil || !strings.Contains(err.Error(), "feed Missing") {
		t.Fatalf("first refresh = %v, %v", changed, err)
	}
	changed, _ = st.Refresh(ctx, opts)
	if changed || notModified.Load() != 1 {
		t.Errorf("second refresh changed=%v, 304s=%d", changed, notModified.Load())
	}
	feeds, _ := st.Feeds(ctx)
	byName := map[string]vuln.Feed{}
	for _, f := range feeds {
		byName[f.Name] = f
	}
	if byName["npm"].Advisories != 2 || byName["npm"].Error != "" || byName["Missing"].Error == "" {
		t.Errorf("feeds = %+v", feeds)
	}

	// Air-gapped: a directory of exports.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "PyPI"), 0o750); err != nil {
		t.Fatal(err)
	}
	pypi := zipOf(t, osv("PYSEC-2021-1", []string{"CVE-2021-1"}, "PyPI", "Django", "", map[string]string{"introduced": "3.0"},
		map[string]string{"fixed": "3.2"}))
	if err := os.WriteFile(filepath.Join(dir, "PyPI", "all.zip"), pypi, 0o600); err != nil {
		t.Fatal(err)
	}
	fileOpts := vuln.FeedOptions{URL: "file://" + dir, Feeds: []string{"PyPI"}}
	if changed, err := st.Refresh(ctx, fileOpts); !changed || err != nil {
		t.Fatalf("directory refresh = %v, %v", changed, err)
	}
	if changed, err := st.Refresh(ctx, fileOpts); changed || err != nil {
		t.Errorf("unchanged directory = %v, %v", changed, err)
	}
	g := vuln.NewGate(st, nil, vuln.Options{})
	if fs := findings(t, g, "pkg:pypi/django@3.1"); len(fs) != 1 || fs[0].Severity != vuln.Unknown {
		t.Errorf("django = %+v", fs)
	}
	if changed, err := st.Refresh(ctx, vuln.FeedOptions{}); changed || err != nil {
		t.Errorf("disabled refresh = %v %v", changed, err)
	}
	if _, err := st.Refresh(ctx, vuln.FeedOptions{URL: "ftp://example.org", Feeds: []string{"npm"}}); err == nil {
		t.Error("ftp feed accepted")
	}
}

func TestExceptionsStore(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	in := &vuln.Exception{Repository: "npm-remote", Package: "pkg:npm/lodash", Advisories: []string{"CVE-2021-23337"},
		Reason: "not reachable from our code", ExpiresAt: time.Now().Add(24 * time.Hour)}
	e, err := st.CreateException(ctx, in, "alice", 30*24*time.Hour)
	if err != nil || e.ID == 0 || e.Approver != "alice" || e.Package != "pkg:npm/lodash" || e.Ecosystem != "npm" {
		t.Fatalf("create = %+v, %v", e, err)
	}
	if _, err := st.CreateException(ctx, &vuln.Exception{Repository: "x"}, "alice", time.Hour); !errors.Is(err, vuln.ErrInvalid) {
		t.Errorf("invalid: %v", err)
	}
	got, err := st.GetException(ctx, e.ID)
	if err != nil || got.Reason != in.Reason {
		t.Errorf("get = %+v, %v", got, err)
	}
	list, _ := st.ListExceptions(ctx, false)
	if len(list) != 1 {
		t.Errorf("list = %+v", list)
	}
	if err := st.DeleteException(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteException(ctx, e.ID); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := st.GetException(ctx, e.ID); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("get deleted: %v", err)
	}
	_ = repo.VulnBlock
}

func TestPruneEvents(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	st := vuln.NewStore(pool)
	for _, age := range []string{"100 days", "1 day"} {
		if _, err := pool.Exec(ctx, `INSERT INTO vuln_events (at, repository, path, purl, outcome, severity, advisories,
			rules, actor, ip) VALUES (now() - $1::interval, 'js', 'a', '', 'blocked', 'high', '{}', '{}', '', '')`, age); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := st.PruneEvents(ctx, 90*24*time.Hour); err != nil || n != 1 {
		t.Errorf("pruned %d, %v", n, err)
	}
}

func TestExceptionRequests(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	week := 7 * 24 * time.Hour
	in := &vuln.ExceptionRequest{Repository: "js", Package: "pkg:npm/lodash", Versions: "4.17.20",
		Advisories: []string{"CVE-2021-23337"}, Reason: "test only", ExpiresAt: time.Now().Add(24 * time.Hour)}
	if _, err := st.CreateRequest(ctx, &vuln.ExceptionRequest{Repository: "*", Package: "pkg:npm/lodash",
		Advisories: []string{"*"}, Reason: "x", ExpiresAt: time.Now().Add(time.Hour)}, "dev", week); !errors.Is(err, vuln.ErrInvalid) {
		t.Errorf("request for every repository: %v", err)
	}
	q, err := st.CreateRequest(ctx, in, "dev", week)
	if err != nil || q.Status != vuln.RequestPending || q.RequestedBy != "dev" || q.Ecosystem != "npm" || q.Package != "pkg:npm/lodash" {
		t.Fatalf("create = %+v, %v", q, err)
	}
	past := time.Now().Add(-time.Hour)
	if _, _, err := st.ApproveRequest(ctx, q.ID, "sec", vuln.RequestDecision{ExpiresAt: &past}, week); !errors.Is(err, vuln.ErrInvalid) {
		t.Errorf("approve with a past expiry: %v", err)
	}
	got, e, err := st.ApproveRequest(ctx, q.ID, "sec", vuln.RequestDecision{Note: " fine "}, week)
	if err != nil || got.Status != vuln.RequestApproved || got.DecidedBy != "sec" || got.Note != "fine" ||
		got.ExceptionID == nil || *got.ExceptionID != e.ID || e.Approver != "sec" || e.Versions != "4.17.20" {
		t.Fatalf("approve = %+v %+v, %v", got, e, err)
	}
	if _, _, err := st.ApproveRequest(ctx, q.ID, "sec", vuln.RequestDecision{}, week); !errors.Is(err, vuln.ErrDecided) {
		t.Errorf("second approve: %v", err)
	}
	if _, err := st.RejectRequest(ctx, q.ID, "sec", vuln.RequestDecision{}); !errors.Is(err, vuln.ErrDecided) {
		t.Errorf("reject approved: %v", err)
	}
	if _, err := st.RejectRequest(ctx, 999999, "sec", vuln.RequestDecision{}); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("reject missing: %v", err)
	}
	q2, _ := st.CreateRequest(ctx, in, "dev", week)
	if r, err := st.RejectRequest(ctx, q2.ID, "sec", vuln.RequestDecision{Note: "no"}); err != nil || r.Status != vuln.RequestRejected {
		t.Errorf("reject = %+v, %v", r, err)
	}
	if l, _ := st.ListRequests(ctx, vuln.RequestPending, 10); len(l) != 0 {
		t.Errorf("pending = %+v", l)
	}
	if l, _ := st.ListRequests(ctx, "", 10); len(l) != 2 || l[0].ID != q2.ID {
		t.Errorf("all = %+v", l)
	}
	// Revoking the exception keeps the request, unlinked.
	if err := st.DeleteException(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	if r, err := st.GetRequest(ctx, q.ID); err != nil || r.ExceptionID != nil {
		t.Errorf("after revoke = %+v, %v", r, err)
	}
	if _, err := st.GetRequest(ctx, 999999); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("get missing: %v", err)
	}
}

// TestImportFencedByFeedsLock: an import run under the feeds' lock commits only while the lock's session lives. When
// the session ends (a failover; here pg_terminate_backend), another node may hold the lock and import, so this
// import rolls back.
func TestImportFencedByFeedsLock(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	st := vuln.NewStore(pool)
	data := npmFixture(t)
	_ = db.WithLock(ctx, pool, db.LockKey("vuln-feeds"), func(ctx context.Context, conn *pgxpool.Conn) error {
		var pid int
		if err := conn.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "SELECT pg_terminate_backend($1, 5000)", pid); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ImportZip(ctx, "npm", bytes.NewReader(data), int64(len(data)), "etag-1"); !errors.Is(err, db.ErrLockLost) {
			t.Errorf("import after the lock was lost: %v, want ErrLockLost", err)
		}
		return nil
	})
	if _, err := st.GetAdvisory(ctx, "CVE-2021-23337"); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("advisory imported under a lost lock: %v", err)
	}
	// Without the lock's context, the import commits.
	if _, err := st.ImportZip(ctx, "npm", bytes.NewReader(data), int64(len(data)), "etag-1"); err != nil {
		t.Fatal(err)
	}
}
