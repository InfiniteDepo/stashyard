// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
	"github.com/infinitedepo/stashyard/internal/system"
)

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	repos *repo.Store
	blobs *blob.Store
	arts  *artifact.Store
	svc   *Service
	srv   *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := dbtest.New(t)
	box, err := secret.NewBox(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32)))
	if err != nil {
		t.Fatal(err)
	}
	drv, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, pool: pool, repos: repo.NewStore(pool, box, nil, func(string) bool { return true }),
		blobs: blob.NewStore(pool, drv)}
	e.arts = artifact.NewStore(pool, e.blobs, slog.New(slog.DiscardHandler))
	e.svc = New(pool, e.repos, e.arts, e.blobs, Options{Poll: 5 * time.Millisecond, LeaderRetry: 20 * time.Millisecond,
		Retention: time.Hour})
	e.arts.SetHook(e.svc)
	e.arts.SetUpdateHook(e.svc.ArtifactUpdated)
	e.repos.OnChange(e.svc.RepositoryChanged)
	mux := http.NewServeMux()
	e.svc.Register(mux)
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

var ctx = context.Background()

// repo creates a generic local repository, with replication enabled for peers if enabled.
func (e *env) repo(name string, enabled bool, peers ...string) *repo.Repository {
	e.t.Helper()
	r, err := e.repos.Create(ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{AllowOverwrite: true, Replication: &repo.Replication{Enabled: enabled, Peers: peers}}})
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) upload(content string) *blob.Upload {
	e.t.Helper()
	u, err := e.blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) put(r *repo.Repository, path, content string) *artifact.Artifact {
	e.t.Helper()
	a, err := e.arts.Put(ctx, r.ID, path, e.upload(content), artifact.PutOptions{Overwrite: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

// key creates the peer if needed and returns a new key of it.
func (e *env) key(peer string) string {
	e.t.Helper()
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: peer}, "test"); err != nil && !errors.Is(err, ErrExists) {
		e.t.Fatal(err)
	}
	secret, _, err := e.svc.CreateKey(ctx, peer, KeyInput{}, "test")
	if err != nil {
		e.t.Fatal(err)
	}
	return secret
}

// follow starts the peer's cursor in each repository with a first snapshot page, as a replica's backfill does,
// and returns the snapshot's head. Rows sequenced before it stay out of the peer's reach.
func (e *env) follow(key string, repos ...string) int64 {
	e.t.Helper()
	var head int64
	for _, name := range repos {
		var snap SnapshotPage
		if code := e.get(key, "/api/replication/v1/repositories/"+name+"/snapshot?limit=1", &snap); code != 200 {
			e.t.Fatalf("snapshot of %s: %d", name, code)
		}
		head = snap.Head
	}
	return head
}

type row struct {
	ID         int64
	Seq        *int64
	Type       string
	Path       string
	Repository string
	Peers      []string
}

func (e *env) rows() []row {
	e.t.Helper()
	rs, err := e.pool.Query(ctx, "SELECT id, seq, type, path, repository, peers FROM replication_feed ORDER BY id")
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rs, pgx.RowToStructByPos[row])
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *env) sequence() int {
	e.t.Helper()
	n, err := e.svc.Sequence(ctx, e.pool)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// get calls the replication API with a key ("" for none) and decodes the answer into v, returning the status.
func (e *env) get(key, path string, v any) int {
	e.t.Helper()
	return e.call(key, path, nil, v)
}

func (e *env) call(key, path string, hdr map[string]string, v any) int {
	e.t.Helper()
	code, _, b := e.do(key, path, hdr)
	if v != nil {
		if bp, ok := v.(*[]byte); ok {
			*bp = b
		} else if err := json.Unmarshal(b, v); err != nil {
			e.t.Fatalf("GET %s: %d %q: %v", path, code, b, err)
		}
	}
	return code
}

// do calls the replication API and returns the status, the headers and the body.
func (e *env) do(key, path string, hdr map[string]string) (int, http.Header, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, val := range hdr {
		req.Header.Set(k, val)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, b
}

// uid returns a live repository's uid.
func (e *env) uid(name string) string {
	e.t.Helper()
	var uid string
	if err := e.pool.QueryRow(ctx, "SELECT uid::text FROM repositories WHERE name = $1", name).Scan(&uid); err != nil {
		e.t.Fatal(err)
	}
	return uid
}

func types(rs []row) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Type + " " + r.Repository + "/" + r.Path
	}
	return out
}

// Feed rows are written only for local repositories with replication enabled, with the peers they grant.
func TestFeedOnlyForReplicatedRepositories(t *testing.T) {
	e := newEnv(t)
	on := e.repo("on", true, "dr-west", "dr-east")
	off := e.repo("off", false, "dr-west")
	plain, err := e.repos.Create(ctx, &repo.Repository{Name: "plain", Format: "generic", Kind: repo.Local})
	if err != nil {
		t.Fatal(err)
	}
	e.put(on, "a/1.txt", "one")
	e.put(off, "a/1.txt", "one")
	e.put(plain, "a/1.txt", "one")
	rs := e.rows()
	if got, want := types(rs), []string{"repository.update on/", "artifact.put on/a/1.txt"}; !slices.Equal(got, want) {
		t.Fatalf("feed = %v, want %v", got, want)
	}
	if !slices.Equal(rs[1].Peers, []string{"dr-west", "dr-east"}) || rs[1].Seq != nil {
		t.Errorf("row = %+v, want the granted peers and no seq yet", rs[1])
	}
	// Enabling replication later starts the feed with the definition.
	off.Local.Replication.Enabled = true
	if _, err := e.repos.Update(ctx, "off", off); err != nil {
		t.Fatal(err)
	}
	e.put(off, "a/2.txt", "two")
	if got := types(e.rows()[2:]); !slices.Equal(got, []string{"repository.update off/", "artifact.put off/a/2.txt"}) {
		t.Errorf("after enabling = %v", got)
	}
}

// A feed row is part of the transaction that commits the change: a change rolled back leaves no row.
func TestFeedRowCommitsWithTheChange(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	before := len(e.rows())

	// Rolled back by the caller.
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in := e.arts.InTx(tx)
	if _, err := in.Put(ctx, r.ID, "rolled-back.txt", e.upload("x"), artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	var inside int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM replication_feed WHERE path = 'rolled-back.txt'").Scan(&inside); err != nil || inside != 1 {
		t.Fatalf("inside the transaction: %d rows, %v; want 1", inside, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Refused by a hard quota, after the row was written in the transaction.
	r.Local.Quota = &quota.Limits{HardArtifacts: 1}
	if _, err := e.repos.Update(ctx, "libs", r); err != nil {
		t.Fatal(err)
	}
	e.put(r, "first.txt", "1")
	if _, err := e.arts.Put(ctx, r.ID, "second.txt", e.upload("2"), artifact.PutOptions{}); !errors.Is(err, quota.ErrExceeded) {
		t.Fatalf("second upload: %v, want the hard quota refusal", err)
	}
	// A delete of a held artifact is refused, and a hold rolled back with its transaction writes nothing.
	if _, err := e.arts.SetLegalHold(ctx, r.ID, "first.txt", true); err != nil {
		t.Fatal(err)
	}
	if err := e.arts.Delete(ctx, r.ID, "first.txt"); !errors.Is(err, artifact.ErrHeld) {
		t.Fatalf("delete of a held artifact: %v", err)
	}
	got := types(e.rows()[before:])
	want := []string{"repository.update libs/", "artifact.put libs/first.txt", "artifact.update libs/first.txt"}
	if !slices.Equal(got, want) {
		t.Errorf("feed = %v, want %v", got, want)
	}
}

// Changes the artifact hook does not see are written too: holds, properties, metadata, the definition and the
// repository's deletion.
func TestFeedUpdatesAndRepositoryEvents(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	a := e.put(r, "f.txt", "content")
	if _, err := e.arts.SetLegalHold(ctx, r.ID, "f.txt", true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.SetLegalHold(ctx, r.ID, "f.txt", false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.SetProperties(ctx, r.ID, "f.txt", map[string]string{"build": "42"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.SetProperties(ctx, r.ID, "f.txt", map[string]string{"build": "42"}); err != nil {
		t.Fatal(err) // unchanged: no row
	}
	if _, err := e.arts.SetMetadata(ctx, r.ID, "f.txt", a.Digest, json.RawMessage(`{"k":"v"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.SetPURL(ctx, r.ID, "f.txt", a.Digest, "pkg:generic/f@1"); err != nil {
		t.Fatal(err)
	}
	if err := e.arts.Delete(ctx, r.ID, "f.txt"); err != nil {
		t.Fatal(err)
	}
	r.Description = "changed"
	if _, err := e.repos.Update(ctx, "libs", r); err != nil {
		t.Fatal(err)
	}
	if err := e.repos.Delete(ctx, "libs"); err != nil {
		t.Fatal(err)
	}
	want := []string{"repository.update libs/", "artifact.put libs/f.txt", "artifact.update libs/f.txt",
		"artifact.update libs/f.txt", "artifact.update libs/f.txt", "artifact.update libs/f.txt",
		"artifact.update libs/f.txt", "artifact.delete libs/f.txt", "repository.update libs/", "repository.delete libs/"}
	if got := types(e.rows()); !slices.Equal(got, want) {
		t.Errorf("feed = %v\nwant %v", got, want)
	}
}

type page = FeedPage

// readAll pages a repository's feed from after to the end, returning the events and the last cursor.
func (e *env) readAll(key, name string, after int64, query string) ([]Event, int64) {
	e.t.Helper()
	var out []Event
	for {
		var raw []byte
		if code := e.get(key, fmt.Sprintf("/api/replication/v1/repositories/%s/feed?after=%d%s", name, after, query), &raw); code != 200 {
			e.t.Fatalf("feed after %d: %d %s", after, code, raw)
		}
		var p page
		if err := json.Unmarshal(raw, &p); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, p.Events...)
		after = p.Next
		if !p.More {
			return out, after
		}
	}
}

// The gap case: a transaction that inserted its row first but commits after a later row was sequenced (and read)
// gets the next seq, above what the reader has seen, so a reader paging by seq does not skip it. Paging by id would.
func TestSequencerLateCommit(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	key := e.key("dr")
	e.follow(key, "libs")
	e.sequence()
	_, cursor := e.readAll(key, "libs", 0, "")

	late, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = late.Rollback(ctx) }()
	lateStore := e.arts.InTx(late)
	if _, err := lateStore.Put(ctx, r.ID, "late.txt", e.upload("late"), artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	e.put(r, "early.txt", "early") // inserted after late.txt's row, committed before it
	if n := e.sequence(); n != 1 {
		t.Fatalf("stamped %d rows, want 1 (late.txt is not committed)", n)
	}
	got, cursor := e.readAll(key, "libs", cursor, "")
	if len(got) != 1 || got[0].Path != "early.txt" {
		t.Fatalf("first read = %+v", got)
	}
	if err := late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	lateStore.Committed()
	e.sequence()
	got2, _ := e.readAll(key, "libs", cursor, "")
	if len(got2) != 1 || got2[0].Path != "late.txt" || got2[0].Seq != got[0].Seq+1 {
		t.Fatalf("after the late commit = %+v, want late.txt at seq %d", got2, got[0].Seq+1)
	}
	var lateID, earlyID int64
	for _, rw := range e.rows() {
		switch rw.Path {
		case "late.txt":
			lateID = rw.ID
		case "early.txt":
			earlyID = rw.ID
		}
	}
	if lateID >= earlyID {
		t.Fatalf("late.txt's row id %d is not below early.txt's %d: the test did not make the gap", lateID, earlyID)
	}
	e.checkGapFree()
}

// checkGapFree: every row has a seq, and the seqs are 1..n without gaps, matching the counter.
func (e *env) checkGapFree() {
	e.t.Helper()
	var n, minSeq, maxSeq, nulls, last int64
	if err := e.pool.QueryRow(ctx, `SELECT count(seq), coalesce(min(seq), 0), coalesce(max(seq), 0),
		count(*) FILTER (WHERE seq IS NULL), (SELECT last_seq FROM replication_feed_state) FROM replication_feed`).
		Scan(&n, &minSeq, &maxSeq, &nulls, &last); err != nil {
		e.t.Fatal(err)
	}
	if nulls != 0 || minSeq != 1 || maxSeq != n || last != n {
		e.t.Errorf("seqs: %d rows numbered %d..%d, %d unnumbered, counter %d; want 1..n without gaps", n, minSeq, maxSeq,
			nulls, last)
	}
}

// waitStamped waits for the sequencer to stamp every row.
func (e *env) waitStamped() {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var pending int
		if err := e.pool.QueryRow(ctx, "SELECT count(*) FROM replication_feed WHERE seq IS NULL").Scan(&pending); err != nil {
			e.t.Fatal(err)
		}
		if pending == 0 {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("%d rows still without a seq", pending)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Under concurrent commits, some held open for a while, a reader following the feed by seq while the sequencer
// runs sees every row exactly once, and each path's changes in the order they committed.
func TestSequencerConcurrentCommits(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	key := e.key("dr")
	e.follow(key, "libs")
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go e.svc.RunSequencer(runCtx)

	const writers, versions = 6, 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	committed := map[string][]string{} // path -> digests in commit order
	for w := range writers {
		wg.Go(func() {
			path := fmt.Sprintf("w%d/file.txt", w)
			for v := range versions {
				content := fmt.Sprintf("%d-%d", w, v)
				u, err := e.blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
				if err != nil {
					t.Error(err)
					return
				}
				// Every other change holds its transaction open for a while after writing its row, so rows of other
				// writers inserted later commit first.
				tx, err := e.pool.Begin(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				in := e.arts.InTx(tx)
				a, err := in.Put(ctx, r.ID, path, u, artifact.PutOptions{Overwrite: true})
				if err != nil {
					t.Error(err)
					_ = tx.Rollback(ctx)
					return
				}
				if (w+v)%2 == 0 {
					time.Sleep(time.Duration(5+w*3) * time.Millisecond)
				}
				mu.Lock() // commit and record under one lock: the record is the commit order
				err = tx.Commit(ctx)
				committed[path] = append(committed[path], a.Digest)
				mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
				in.Committed()
			}
		})
	}
	// A reader follows the feed meanwhile.
	var seen []Event
	cursor := int64(0)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for finished := false; !finished; {
		select {
		case <-done:
			finished = true
		case <-time.After(3 * time.Millisecond):
		}
		got, next := e.readAll(key, "libs", cursor, "")
		seen, cursor = append(seen, got...), next
	}
	// Everything is committed: wait for the sequencer to stamp the rest, and read to the end.
	e.waitStamped()
	got, _ := e.readAll(key, "libs", cursor, "")
	seen = append(seen, got...)
	e.checkGapFree()

	var puts []Event
	for i, ev := range seen {
		if i > 0 && ev.Seq != seen[i-1].Seq+1 {
			t.Fatalf("the reader saw seq %d after %d", ev.Seq, seen[i-1].Seq)
		}
		if ev.Type == EventPut {
			puts = append(puts, ev)
		}
	}
	if len(puts) != writers*versions {
		t.Fatalf("the reader saw %d uploads, want %d", len(puts), writers*versions)
	}
	order := map[string][]string{}
	for _, ev := range puts {
		order[ev.Path] = append(order[ev.Path], ev.Digest)
	}
	for path, want := range committed {
		if !slices.Equal(order[path], want) {
			t.Errorf("%s: feed order %v, commit order %v", path, order[path], want)
		}
	}
}

// Writers race on the same paths, with nothing ordering their commits but the database: the reader sees every
// upload exactly once, without gaps, and the last upload of each path in the feed is the artifact stored there,
// whether the changes of a path were numbered as they came or many in one batch.
func TestSequencerConcurrentSamePaths(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	key := e.key("dr")
	e.follow(key, "libs")
	const writers, versions, paths = 6, 8, 3
	upload := func(w, v int) {
		u, err := e.blobs.Ingest(ctx, strings.NewReader(fmt.Sprintf("%d-%d", w, v)), blob.Expect{Size: -1})
		if err != nil {
			t.Error(err)
			return
		}
		tx, err := e.pool.Begin(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		in := e.arts.InTx(tx)
		if _, err := in.Put(ctx, r.ID, fmt.Sprintf("shared/%d.txt", (w+v)%paths), u,
			artifact.PutOptions{Overwrite: true}); err != nil {
			t.Error(err)
			_ = tx.Rollback(ctx)
			return
		}
		if (w+v)%2 == 0 {
			time.Sleep(time.Duration(2+w) * time.Millisecond)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Error(err)
			return
		}
		in.Committed()
	}
	sequencer := func() func() {
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { e.svc.RunSequencer(runCtx); close(done) }()
		return func() { stop(); <-done }
	}

	// Round one: the sequencer numbers the uploads as they commit, while a reader follows the feed.
	stop := sequencer()
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for v := range versions {
				upload(w, v)
			}
		})
	}
	var seen []Event
	cursor := int64(0)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for finished := false; !finished; {
		select {
		case <-done:
			finished = true
		case <-time.After(3 * time.Millisecond):
		}
		got, next := e.readAll(key, "libs", cursor, "")
		seen, cursor = append(seen, got...), next
	}
	e.waitStamped()
	stop()
	// Round two: the uploads commit while no sequencer runs, and one batch numbers them all, several to each path.
	for w := range writers {
		wg.Go(func() { upload(w, versions) })
	}
	wg.Wait()
	stop = sequencer()
	defer stop()
	e.waitStamped()
	got, _ := e.readAll(key, "libs", cursor, "")
	seen = append(seen, got...)
	e.checkGapFree()

	last := map[string]string{}
	digests := map[string]bool{}
	for i, ev := range seen {
		if i > 0 && ev.Seq != seen[i-1].Seq+1 {
			t.Fatalf("the reader saw seq %d after %d", ev.Seq, seen[i-1].Seq)
		}
		if ev.Type == EventPut {
			if digests[ev.Digest] {
				t.Errorf("upload %s seen twice", ev.Digest)
			}
			digests[ev.Digest] = true
			last[ev.Path] = ev.Digest
		}
	}
	if len(digests) != writers*(versions+1) || len(last) != paths {
		t.Fatalf("the reader saw %d uploads to %d paths, want %d to %d", len(digests), len(last), writers*(versions+1), paths)
	}
	for path, digest := range last {
		a, err := e.arts.Get(ctx, r.ID, path)
		if err != nil || a.Digest != digest {
			t.Errorf("%s: the feed ends with %s, the repository holds %+v %v", path, digest, a, err)
		}
	}
}

// The leader's database session ends in the middle of a stamping transaction, after it numbered rows and before
// the counter moved: nothing of it commits, the other node takes over, and the rows are numbered once, without gaps.
func TestSequencerFenceLostMidStamp(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	key := e.key("dr")
	e.follow(key, "libs")
	var killed atomic.Bool
	e.svc.stamped = func(ctx context.Context, tx pgx.Tx) {
		if killed.Swap(true) {
			return
		}
		var pid int32
		if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Error(err)
			return
		}
		var ok bool
		if err := e.pool.QueryRow(context.Background(), "SELECT pg_terminate_backend($1, 5000)", pid).Scan(&ok); err != nil || !ok {
			t.Errorf("terminate the leader's session: %v %v", ok, err)
		}
	}
	other := New(e.pool, e.repos, e.arts, e.blobs, Options{Poll: 5 * time.Millisecond, LeaderRetry: 20 * time.Millisecond})
	for i := range 5 {
		e.put(r, fmt.Sprintf("%d.txt", i), fmt.Sprint(i))
	}
	ctxA, stopA := context.WithCancel(ctx)
	defer stopA()
	doneA := make(chan struct{})
	go func() { e.svc.RunSequencer(ctxA); close(doneA) }()
	deadline := time.Now().Add(10 * time.Second)
	for !killed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the leader never stamped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The session is gone: the stamps it made were never committed, and the lock is free.
	var stamped, counter int64
	if err := e.pool.QueryRow(ctx, `SELECT count(seq), (SELECT last_seq FROM replication_feed_state)
		FROM replication_feed`).Scan(&stamped, &counter); err != nil || stamped != 0 || counter != 0 {
		t.Fatalf("after the session ended: %d rows stamped, counter %d, %v; want none", stamped, counter, err)
	}
	stopA()
	<-doneA
	ctxB, stopB := context.WithCancel(ctx)
	defer stopB()
	go other.RunSequencer(ctxB)
	e.waitStamped()
	e.checkGapFree()
	events, _ := e.readAll(key, "libs", 0, "")
	puts := 0
	for i, ev := range events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("event %d has seq %d", i, ev.Seq)
		}
		if ev.Type == EventPut {
			puts++
		}
	}
	if puts != 5 {
		t.Errorf("%d uploads in the feed, want 5", puts)
	}
}

// Two nodes run the sequencer loop; one leads at a time, and the other takes over when it stops.
func TestSequencerOneLeader(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	other := New(e.pool, e.repos, e.arts, e.blobs, Options{Poll: 5 * time.Millisecond, LeaderRetry: 20 * time.Millisecond})
	ctxA, stopA := context.WithCancel(ctx)
	ctxB, stopB := context.WithCancel(ctx)
	defer stopA()
	defer stopB()
	doneA, doneB := make(chan struct{}), make(chan struct{})
	go func() { e.svc.RunSequencer(ctxA); close(doneA) }()
	go func() { other.RunSequencer(ctxB); close(doneB) }()

	waitFor := func(what string, f func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !f() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("a leader", func() bool { return e.svc.Leading() || other.Leading() })
	for range 100 {
		if e.svc.Leading() && other.Leading() {
			t.Fatal("both nodes run the sequencer")
		}
		time.Sleep(2 * time.Millisecond)
	}
	leader, follower, stopLeader, leaderDone := e.svc, other, stopA, doneA
	if other.Leading() {
		leader, follower, stopLeader, leaderDone = other, e.svc, stopB, doneB
	}
	e.put(r, "one.txt", "1")
	waitFor("the leader to stamp", func() bool { return e.rows()[1].Seq != nil })
	// Taking the lead checked the database server's identity first (and recorded it).
	var recorded bool
	if err := e.pool.QueryRow(ctx, `SELECT pg_system_id IS NOT NULL AND pg_timeline IS NOT NULL
		FROM replication_feed_state`).Scan(&recorded); err != nil || !recorded {
		t.Errorf("the leader did not record the server's identity: %v", err)
	}

	stopLeader()
	<-leaderDone
	if leader.Leading() {
		t.Fatal("a stopped node still leads")
	}
	waitFor("the other node to take over", follower.Leading)
	e.put(r, "two.txt", "2")
	waitFor("the new leader to stamp", func() bool { return e.rows()[2].Seq != nil })
	e.checkGapFree()
}

// Feed pages: include and exclude filters, limits, next and more; repository events always pass the filters.
func TestFeedFilteringAndPaging(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	other := e.repo("other", true, "dr")
	key := e.key("dr")
	e.follow(key, "libs", "other")
	for i := range 5 {
		e.put(r, fmt.Sprintf("keep/%d.txt", i), fmt.Sprint(i))
		e.put(r, fmt.Sprintf("skip/%d.txt", i), fmt.Sprint(i))
		e.put(other, fmt.Sprintf("keep/%d.txt", i), fmt.Sprint(i))
	}
	e.sequence()

	all, last := e.readAll(key, "libs", 0, "")
	if len(all) != 11 || all[0].Type != EventRepositoryUpdate {
		t.Fatalf("all events = %d, first %+v", len(all), all[0])
	}
	var head struct{ Head int64 }
	e.get(key, "/api/replication/v1/info", &head)
	if last != head.Head {
		t.Errorf("the last cursor %d is not the head %d", last, head.Head)
	}
	filtered, last2 := e.readAll(key, "libs", 0, "&include=keep/**&exclude=keep/3.txt")
	var paths []string
	for _, ev := range filtered {
		paths = append(paths, ev.Path)
	}
	if want := []string{"", "keep/0.txt", "keep/1.txt", "keep/2.txt", "keep/4.txt"}; !slices.Equal(paths, want) {
		t.Errorf("filtered = %v, want %v", paths, want)
	}
	if last2 != last {
		t.Errorf("filtered rows did not advance the cursor: %d, want %d", last2, last)
	}

	// Paging: limit 4 gives pages of up to 4 rows looked at, next at the last row of a page; the definition's
	// event passes the path filters.
	var p page
	e.get(key, "/api/replication/v1/repositories/libs/feed?limit=4&include=skip/**", &p)
	if !p.More || p.Next != all[3].Seq || len(p.Events) != 2 || p.Events[1].Path != "skip/0.txt" {
		t.Errorf("first page = %+v", p)
	}
	if p.FeedID == "" || p.Protocol != Protocol || p.Epoch != 1 || p.Repository.UID == "" {
		t.Errorf("page header = %+v %+v", p.FeedHeader, p.Repository)
	}
	paged, _ := e.readAll(key, "libs", 0, "&limit=3")
	if len(paged) != len(all) {
		t.Errorf("paging by 3 read %d events, want %d", len(paged), len(all))
	}
	for _, bad := range []string{"after=-1", "after=x", "limit=0", "include=a/**/b**"} {
		if code := e.get(key, "/api/replication/v1/repositories/libs/feed?"+bad, nil); code != 400 {
			t.Errorf("feed?%s = %d, want 400", bad, code)
		}
	}
	if code := e.call(key, "/api/replication/v1/info", map[string]string{HeaderProtocol: "2"}, nil); code != 400 {
		t.Errorf("protocol 2 = %d, want 400", code)
	}
}

// A replication key reads only the repositories that grant its peer, and only the replication API takes it.
// Other credentials are refused there, and so are revoked and expired keys.
func TestKeyScope(t *testing.T) {
	e := newEnv(t)
	granted := e.repo("granted", true, "dr")
	e.repo("other-peer", true, "elsewhere")
	e.repo("disabled", false, "dr")
	e.put(granted, "f.txt", "x")
	key := e.key("dr")
	e.follow(key, "granted")
	e.sequence()

	var list RepositoryList
	if code := e.get(key, "/api/replication/v1/repositories", &list); code != 200 || len(list.Repositories) != 1 ||
		list.Repositories[0].Name != "granted" {
		t.Errorf("repositories = %d %+v", code, list)
	}
	for _, name := range []string{"granted", "other-peer", "disabled", "missing"} {
		want := 404
		if name == "granted" {
			want = 200
		}
		for _, p := range []string{"", "/feed", "/snapshot", "/record?path=f.txt&uid=" + e.uid("granted")} {
			if code := e.get(key, "/api/replication/v1/repositories/"+name+p, nil); code != want {
				t.Errorf("%s%s = %d, want %d", name, p, code, want)
			}
		}
	}
	a, err := e.arts.Get(ctx, granted.ID, "f.txt")
	if err != nil {
		t.Fatal(err)
	}
	if code := e.get(key, "/api/replication/v1/repositories/other-peer/blobs/"+a.Digest+"?uid="+e.uid("other-peer"), nil); code != 404 {
		t.Errorf("a blob through another peer's repository = %d, want 404", code)
	}

	for name, cred := range map[string]string{
		"none":        "",
		"API key":     "sy_" + strings.Repeat("a", 43),
		"SCIM token":  "syscim_" + strings.Repeat("a", 43),
		"unknown key": "syr_" + strings.Repeat("a", 43),
		"bare word":   "admin",
	} {
		var body ErrorBody
		if code := e.get(cred, "/api/replication/v1/info", &body); code != 401 || body.FeedHeader != nil {
			t.Errorf("%s: %d %+v, want 401 without the feed's header", name, code, body)
		}
		if code := e.get(cred, "/api/replication/v1/nothing-here", nil); code != 401 {
			t.Errorf("%s on an unknown route: %d, want 401", name, code)
		}
	}
	if code := e.get(key, "/api/replication/v1/nothing-here", nil); code != 404 {
		t.Errorf("an unknown route with a key: %d, want 404", code)
	}
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/replication/v1/info", nil)
	req.SetBasicAuth("dr", key)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the key as a basic auth password: %v %v, want 401", res, err)
	} else {
		_ = res.Body.Close()
	}

	// Revoked and expired keys stop at once.
	keys, err := e.svc.Keys(ctx, "dr")
	if err != nil || len(keys) != 1 {
		t.Fatal(keys, err)
	}
	if _, err := e.svc.DeleteKey(ctx, "dr", keys[0].ID); err != nil {
		t.Fatal(err)
	}
	if code := e.get(key, "/api/replication/v1/info", nil); code != 401 {
		t.Errorf("revoked key: %d, want 401", code)
	}
	// A key's expiry is set from expiresIn; once it has passed (moved into the past here, rather than waited for),
	// the key no longer works.
	d := iam.Duration(time.Hour)
	expiring, info, err := e.svc.CreateKey(ctx, "dr", KeyInput{Name: "short", ExpiresIn: &d}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if info.ExpiresAt == nil || time.Until(*info.ExpiresAt) < 59*time.Minute || time.Until(*info.ExpiresAt) > time.Hour {
		t.Errorf("expiresAt = %v, want an hour from now", info.ExpiresAt)
	}
	if code := e.get(expiring, "/api/replication/v1/info", nil); code != 200 {
		t.Errorf("fresh key: %d, want 200", code)
	}
	if _, err := e.pool.Exec(ctx, "UPDATE replication_keys SET expires_at = now() - interval '1 second' WHERE id = $1",
		info.ID); err != nil {
		t.Fatal(err)
	}
	if code := e.get(expiring, "/api/replication/v1/info", nil); code != 401 {
		t.Errorf("expired key: %d, want 401", code)
	}
	// Removing the grant takes the repository away from the peer.
	newKey := e.key("dr")
	e.follow(newKey, "granted")
	granted.Local.Replication.Peers = []string{"elsewhere"}
	if _, err := e.repos.Update(ctx, "granted", granted); err != nil {
		t.Fatal(err)
	}
	if code := e.get(newKey, "/api/replication/v1/repositories/granted/feed", nil); code != 404 {
		t.Errorf("feed after the grant was removed: %d, want 404", code)
	}
}

// Records, snapshots and blobs: what a peer converges to.
func TestRecordSnapshotAndBlob(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	key := e.key("dr")
	content := strings.Repeat("0123456789", 100)
	a := e.put(r, "b/big.bin", content)
	e.put(r, "a/small.txt", "small")
	e.put(r, "c/skip.txt", "skip")
	if _, err := e.arts.SetProperties(ctx, r.ID, "b/big.bin", map[string]string{"build": "7"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.SetLegalHold(ctx, r.ID, "b/big.bin", true); err != nil {
		t.Fatal(err)
	}
	e.sequence()

	var rec RecordDoc
	uid := e.uid("libs")
	if code := e.get(key, "/api/replication/v1/repositories/libs/record?path=b/big.bin&uid="+uid, &rec); code != 200 {
		t.Fatalf("record = %d", code)
	}
	if rec.Record.Digest != a.Digest || rec.Record.Size != int64(len(content)) || !rec.Record.LegalHold ||
		rec.Record.Properties["build"] != "7" || rec.Head == 0 || rec.FeedID == "" {
		t.Errorf("record = %+v %+v", rec.Record, rec.FeedHeader)
	}
	var missing ErrorBody
	if code := e.get(key, "/api/replication/v1/repositories/libs/record?path=nope&uid="+uid, &missing); code != 404 ||
		missing.Code != CodeNotFound || missing.FeedHeader == nil || missing.FeedID == "" {
		t.Errorf("missing record = %d %+v", code, missing)
	}

	var snap SnapshotPage
	var paths []string
	after := ""
	head := int64(-1)
	for {
		snap = SnapshotPage{}
		if code := e.get(key, "/api/replication/v1/repositories/libs/snapshot?limit=1&exclude=c/**&after="+after, &snap); code != 200 {
			t.Fatalf("snapshot = %d", code)
		}
		if head < 0 {
			head = snap.Head
		}
		for _, r := range snap.Records {
			paths = append(paths, r.Path)
		}
		after = snap.Next
		if !snap.More {
			break
		}
	}
	if !slices.Equal(paths, []string{"a/small.txt", "b/big.bin"}) || head == 0 {
		t.Errorf("snapshot = %v, head %d", paths, head)
	}

	var body []byte
	blobPath := "/api/replication/v1/repositories/libs/blobs/" + a.Digest + "?uid=" + uid
	if code := e.get(key, blobPath, &body); code != 200 || string(body) != content {
		t.Errorf("blob = %d, %d bytes", code, len(body))
	}
	if code := e.call(key, blobPath, map[string]string{"Range": "bytes=990-"}, &body); code != 206 || string(body) != content[990:] {
		t.Errorf("blob range = %d %q", code, body)
	}
	if code := e.call(key, blobPath, map[string]string{"Range": "bytes=5000-"}, nil); code != 416 {
		t.Errorf("blob range past the end = %d, want 416", code)
	}
	if code := e.get(key, "/api/replication/v1/repositories/libs/blobs/sha256:"+strings.Repeat("0", 64)+"?uid="+uid, nil); code != 404 {
		t.Errorf("unknown blob = %d, want 404", code)
	}
}

// A deleted repository's remaining rows, its delete among them, are served to the peers it granted, and only to
// them; a new repository of the same name is another feed (another uid).
func TestDeletedRepositoryFeed(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	key := e.key("dr")
	stranger := e.key("stranger")
	e.follow(key, "libs")
	e.put(r, "f.txt", "x")
	e.sequence()
	var first page
	e.get(key, "/api/replication/v1/repositories/libs/feed", &first)
	oldUID := first.Repository.UID
	if err := e.repos.Delete(ctx, "libs"); err != nil {
		t.Fatal(err)
	}
	e.sequence()
	var p page
	if code := e.get(key, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", first.Next), &p); code != 200 ||
		!p.Repository.Deleted || len(p.Events) != 1 || p.Events[0].Type != EventRepositoryDelete {
		t.Fatalf("feed of the deleted repository = %d %+v", code, p)
	}
	if code := e.get(stranger, "/api/replication/v1/repositories/libs/feed", nil); code != 404 {
		t.Errorf("another peer reads the deleted repository's feed: %d", code)
	}
	if code := e.get(key, "/api/replication/v1/repositories/libs/snapshot", nil); code != 404 {
		t.Errorf("snapshot of the deleted repository = %d, want 404", code)
	}
	again := e.repo("libs", true, "dr")
	e.follow(key, "libs")
	e.put(again, "g.txt", "y")
	e.sequence()
	var fresh page
	e.get(key, "/api/replication/v1/repositories/libs/feed", &fresh)
	if fresh.Repository.UID == oldUID || fresh.Repository.Deleted {
		t.Errorf("the new repository = %+v, want a new uid", fresh.Repository)
	}
	var old page
	if code := e.get(key, "/api/replication/v1/repositories/libs/feed?uid="+oldUID+fmt.Sprintf("&after=%d", first.Next), &old); code != 200 ||
		!old.Repository.Deleted || len(old.Events) != 1 {
		t.Errorf("the old repository by uid = %d %+v", code, old)
	}
	// A replica following the old repository is not handed the new one's records or blobs: its uid is asked for,
	// and does not match (409). Without a uid, the repository and snapshot are the new one's; record and blob
	// require it.
	g, err := e.arts.Get(ctx, again.ID, "g.txt")
	if err != nil {
		t.Fatal(err)
	}
	newUID := e.uid("libs")
	for _, p := range []string{"", "/snapshot", "/record?path=g.txt", "/blobs/" + g.Digest} {
		sep := "?"
		if strings.Contains(p, "?") {
			sep = "&"
		}
		var body ErrorBody
		if code := e.get(key, "/api/replication/v1/repositories/libs"+p+sep+"uid="+oldUID, &body); code != 409 ||
			body.Code != CodeRepositoryReplaced {
			t.Errorf("%s with the old uid = %d %+v, want 409 repository_replaced", p, code, body)
		}
		if code := e.get(key, "/api/replication/v1/repositories/libs"+p+sep+"uid="+newUID, nil); code != 200 {
			t.Errorf("%s with the new uid = %d, want 200", p, code)
		}
	}
	for _, p := range []string{"/record?path=g.txt", "/blobs/" + g.Digest} {
		if code := e.get(key, "/api/replication/v1/repositories/libs"+p, nil); code != 400 {
			t.Errorf("%s without a uid = %d, want 400", p, code)
		}
	}
	// A uid that is no repository the peer followed: 409 while the name is someone else's; a malformed one: 400.
	var body ErrorBody
	if code := e.get(key, "/api/replication/v1/repositories/libs/feed?uid=00000000-0000-4000-8000-000000000000", &body); code != 409 ||
		body.Code != CodeRepositoryReplaced {
		t.Errorf("feed with an unknown uid = %d %+v, want 409", code, body)
	}
	if code := e.get(key, "/api/replication/v1/repositories/libs/feed?uid=not-a-uuid", nil); code != 400 {
		t.Errorf("feed with a malformed uid = %d, want 400", code)
	}
}

// Retention deletes rows every cursor of their repository has read, and rows of repositories nobody follows; it
// keeps the others until they are older than the retention, then deletes them and makes the peers that missed them
// resync (410), never skipping silently. A peer that re-sends a lower cursor is served while the rows are there.
// TestFeedGauges: the metrics collector reads the feed's size through indexes and the table statistics.
func TestFeedGauges(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true)
	gauges := func() map[string]float64 {
		c := metrics.NewCollector(e.pool, slog.New(slog.DiscardHandler))
		c.Refresh(ctx)
		reg := prometheus.NewRegistry()
		reg.MustRegister(c)
		fams, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, f := range fams {
			for _, m := range f.GetMetric() {
				name := f.GetName()
				for _, l := range m.GetLabel() {
					name += "/" + l.GetValue()
				}
				out[name] = m.GetGauge().GetValue()
			}
		}
		return out
	}
	e.put(r, "a.txt", "a")
	e.put(r, "b.txt", "b")
	if _, err := e.pool.Exec(ctx, "UPDATE replication_feed SET created_at = now() - interval '1 hour'"); err != nil {
		t.Fatal(err)
	}
	g := gauges()
	pending := float64(len(e.rows()))
	if g["stashyard_replication_feed_retained_rows/pending"] != pending || g["stashyard_replication_feed_unsequenced_seconds"] < 3000 ||
		g["stashyard_replication_feed_oldest_seconds"] < 3000 {
		t.Errorf("before sequencing: %v, want %v pending an hour old", g, pending)
	}
	// Before the table statistics see them, the pending rows still count.
	if st, err := e.svc.Stats(ctx); err != nil || st.Retained < int64(pending) || st.Unsequenced != int64(pending) {
		t.Errorf("stats before sequencing = %+v %v", st, err)
	}
	e.sequence()
	if _, err := e.pool.Exec(ctx, "ANALYZE replication_feed"); err != nil {
		t.Fatal(err)
	}
	g = gauges()
	if g["stashyard_replication_feed_retained_rows/pending"] != 0 || g["stashyard_replication_feed_unsequenced_seconds"] != 0 ||
		g["stashyard_replication_feed_retained_rows/sequenced"] != pending || g["stashyard_replication_feed_oldest_seconds"] < 3000 {
		t.Errorf("after sequencing: %v, want %v sequenced", g, pending)
	}
	st, err := e.svc.Stats(ctx)
	if err != nil || st.Retained != int64(pending) || st.Unsequenced != 0 || st.Oldest == nil || st.OldestUnsequenced != nil {
		t.Errorf("stats = %+v %v", st, err)
	}
}

// TestExpiredFloors: rows of several repositories expire in one batch, and each repository's cursors get the floor
// of their own repository's rows, not another's.
func TestExpiredFloors(t *testing.T) {
	e := newEnv(t)
	a, b := e.repo("alpha", true, "site"), e.repo("beta", true, "site")
	key := e.key("site")
	e.follow(key, "alpha", "beta")
	e.put(a, "a.txt", "a")
	e.put(b, "b.txt", "b")
	e.put(a, "a2.txt", "a2")
	e.sequence()
	if _, err := e.pool.Exec(ctx, "UPDATE replication_feed SET created_at = now() - interval '2 hours'"); err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{}
	for _, r := range e.rows() {
		if r.Seq != nil {
			want[r.Repository] = max(want[r.Repository], *r.Seq)
		}
	}
	if res, err := e.svc.Prune(ctx); err != nil || res.Expired == 0 || len(e.rows()) != 0 {
		t.Fatalf("prune = %+v %v, %d rows left; want every row expired", res, err, len(e.rows()))
	}
	rs, err := e.pool.Query(ctx, `SELECT r.name, c.floor_seq FROM replication_peer_cursors c
		JOIN repositories r ON r.uid = c.repository_uid`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for rs.Next() {
		var name string
		var floor int64
		if err := rs.Scan(&name, &floor); err != nil {
			t.Fatal(err)
		}
		got[name] = floor
	}
	if rs.Err() != nil || got["alpha"] != want["alpha"] || got["beta"] != want["beta"] || want["alpha"] == want["beta"] {
		t.Errorf("floors = %v, want %v", got, want)
	}
}

func TestRetention(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "fast", "slow", "idle")
	solo := e.repo("solo", true) // no peers: nothing to wait for
	fast, slow := e.key("fast"), e.key("slow")
	e.key("idle") // granted, but never started: it will start from a snapshot, and holds no rows
	e.follow(fast, "libs")
	e.follow(slow, "libs")
	for i := range 3 {
		e.put(r, fmt.Sprintf("%d.txt", i), fmt.Sprint(i))
	}
	e.put(solo, "s.txt", "s")
	e.sequence()

	if _, err := e.svc.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if got := types(e.rows()); len(got) != 4 || !strings.HasPrefix(got[0], "repository.update libs") {
		t.Fatalf("after pruning unread rows: %v (solo's rows go: nobody follows it)", got)
	}
	// fast reads everything (its next request reports the cursor), slow only the first two rows.
	_, end := e.readAll(fast, "libs", 0, "")
	e.readAll(fast, "libs", end, "")
	var p page
	e.get(slow, "/api/replication/v1/repositories/libs/feed?limit=2", &p)
	e.get(slow, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?limit=2&after=%d", p.Next), nil)
	res, err := e.svc.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Read != 2 || res.Expired != 0 || len(e.rows()) != 2 {
		t.Errorf("prune = %+v, %d rows left; want the 2 rows both cursors read deleted", res, len(e.rows()))
	}
	// fast re-sends a cursor below the rows deleted: they are gone, so it resyncs; one at the rows kept is served.
	var gone ErrorBody
	if code := e.get(fast, "/api/replication/v1/repositories/libs/feed?after=1", &gone); code != 410 || gone.Code != CodeCursorExpired {
		t.Errorf("a cursor below deleted rows = %d %+v, want 410 cursor_expired", code, gone)
	}
	if code := e.get(fast, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", p.Next), nil); code != 200 {
		t.Errorf("a lower cursor whose rows are kept = %d, want 200", code)
	}
	// ... and its cursor stays where it was: an ack never goes down, or retention would wait again for rows read.
	var acked int64
	if err := e.pool.QueryRow(ctx, `SELECT c.acked_seq FROM replication_peer_cursors c JOIN replication_peers p
		ON p.id = c.peer_id WHERE p.name = 'fast'`).Scan(&acked); err != nil || acked != end {
		t.Errorf("fast's acked cursor = %d %v, want %d", acked, err, end)
	}

	// The rest grows old: retention deletes it, and slow's cursor has expired.
	if _, err := e.pool.Exec(ctx, "UPDATE replication_feed SET created_at = now() - interval '2 hours'"); err != nil {
		t.Fatal(err)
	}
	if res, err = e.svc.Prune(ctx); err != nil || res.Expired != 2 {
		t.Fatalf("prune = %+v %v, want 2 expired", res, err)
	}
	if code := e.get(slow, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", p.Next), &gone); code != 410 ||
		gone.Code != CodeCursorExpired {
		t.Errorf("slow's cursor = %d %+v, want 410 cursor_expired", code, gone)
	}
	// fast had read them: its cursor is fine.
	if code := e.get(fast, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", end), nil); code != 200 {
		t.Errorf("fast's cursor = %d, want 200", code)
	}
	// After a snapshot, slow follows from the head.
	var snap SnapshotPage
	e.get(slow, "/api/replication/v1/repositories/libs/snapshot", &snap)
	if code := e.get(slow, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", snap.Head), nil); code != 200 {
		t.Errorf("slow after a resync = %d, want 200", code)
	}
	// A cursor past the head is refused.
	var ahead ErrorBody
	if code := e.get(fast, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", end+100), &ahead); code != 409 ||
		ahead.Code != CodeCursorAhead {
		t.Errorf("a cursor past the head = %d %+v, want 409 cursor_ahead", code, ahead)
	}
	st, err := e.svc.Stats(ctx)
	if err != nil || st.Oldest != nil || st.Unsequenced != 0 || st.Head != end || st.Retention != "1h0m0s" {
		t.Errorf("stats = %+v %v", st, err)
	}
	// Peer status shows the cursors.
	peer, err := e.svc.Peer(ctx, "slow")
	if err != nil || len(peer.Cursors) != 1 || peer.Cursors[0].FloorSeq == 0 || peer.Cursors[0].AckedSeq != snap.Head || !slices.Equal(peer.Repositories, []string{"libs"}) {
		t.Errorf("peer = %+v %v", peer, err)
	}
}

// A peer that loses a repository and gets it back never takes up its old cursor across the changes it could not
// see: replication turned off and on again, the peer removed from the grants and added again, the peer deleted
// and created again under the same name. Each time the old cursor gets 410 snapshot_required, and the snapshot
// has what changed meanwhile. Retention keeps rows for the peers that follow the repository.
func TestGrantChangesRequireResync(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr", "other")
	key := e.key("dr")
	e.follow(key, "libs")
	n := 0
	put := func() string {
		n++
		path := fmt.Sprintf("f%d.txt", n)
		e.put(r, path, path)
		return path
	}
	put()
	e.sequence()
	_, cursor := e.readAll(key, "libs", 0, "")

	check := func(what string, key string, missed string) {
		t.Helper()
		e.sequence()
		var body ErrorBody
		if code := e.get(key, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", cursor), &body); code != 410 ||
			body.Code != CodeSnapshotRequired {
			t.Fatalf("%s: the old cursor %d = %d %+v, want 410 snapshot_required", what, cursor, code, body)
		}
		var snap SnapshotPage
		e.get(key, "/api/replication/v1/repositories/libs/snapshot", &snap)
		found := false
		for _, rec := range snap.Records {
			found = found || rec.Path == missed
		}
		if !found {
			t.Errorf("%s: the snapshot lacks %s, changed while the peer had no access", what, missed)
		}
		_, cursor = e.readAll(key, "libs", snap.Head, "")
	}
	update := func(f func(*repo.Replication)) {
		t.Helper()
		f(r.Local.Replication)
		var err error
		if r, err = e.repos.Update(ctx, "libs", r); err != nil {
			t.Fatal(err)
		}
	}

	// (a) Replication turned off, a change, turned on again. Turning it off is in the feed too.
	before := len(e.rows())
	update(func(rp *repo.Replication) { rp.Enabled = false })
	if got := types(e.rows()[before:]); !slices.Equal(got, []string{"repository.update libs/"}) {
		t.Errorf("turning replication off wrote %v, want a repository.update", got)
	}
	missed := put()
	update(func(rp *repo.Replication) { rp.Enabled = true })
	check("replication off and on", key, missed)

	// (b) The peer removed from the grants, a change, added again.
	update(func(rp *repo.Replication) { rp.Peers = []string{"other"} })
	missed = put()
	update(func(rp *repo.Replication) { rp.Peers = []string{"dr", "other"} })
	check("peer removed and added", key, missed)

	// (c) The peer deleted and created again under the same name, with a new key.
	if err := e.svc.DeletePeer(ctx, "dr"); err != nil {
		t.Fatal(err)
	}
	missed = put()
	key = e.key("dr")
	check("peer deleted and created", key, missed)

	// A change that keeps the grant keeps the cursor.
	update(func(rp *repo.Replication) { rp.Peers = []string{"dr", "other", "third"} })
	e.sequence()
	if _, err := e.svc.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if code := e.get(key, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", cursor), nil); code != 200 {
		t.Errorf("after a change that keeps the grant: %d, want 200", code)
	}
}

// Keys are stored hashed; peers and keys are managed and refused as documented.
func TestPeersAndKeys(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "Bad Name"}, "test"); err == nil {
		t.Error("a bad peer name was accepted")
	}
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "dr"}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "dr"}, "test"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate peer: %v", err)
	}
	secret, k, err := e.svc.CreateKey(ctx, "dr", KeyInput{Name: "primary"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "syr_") || !strings.HasPrefix(k.Hint, "syr_") || k.Peer != "dr" {
		t.Errorf("key = %q %+v", secret, k)
	}
	var stored int
	if err := e.pool.QueryRow(ctx, "SELECT count(*) FROM replication_keys WHERE hint LIKE '%' || $1 || '%' OR encode(hash, 'escape') LIKE '%' || $1 || '%'",
		secret[10:]).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("the secret is stored: %d %v", stored, err)
	}
	if _, _, err := e.svc.CreateKey(ctx, "nobody", KeyInput{}, "test"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a key for a missing peer: %v", err)
	}
	if _, err := e.svc.DeleteKey(ctx, "other", k.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking through another peer: %v", err)
	}
	if err := e.svc.DeletePeer(ctx, "dr"); err != nil {
		t.Fatal(err)
	}
	if code := e.get(secret, "/api/replication/v1/info", nil); code != 401 {
		t.Errorf("a deleted peer's key: %d, want 401", code)
	}
}

// Every answer of the replication API says what it is: JSON with its content type, or blob bytes as an
// application/octet-stream attachment (never the artifact's own content type), and none may be sniffed.
func TestResponseHeaders(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	key := e.key("dr")
	e.follow(key, "libs")
	page := "<html><script>alert(1)</script></html>"
	a, err := e.arts.Put(ctx, r.ID, "page.html", e.upload(page), artifact.PutOptions{ContentType: "text/html"})
	if err != nil {
		t.Fatal(err)
	}
	e.sequence()
	uid := e.uid("libs")
	blobPath := "/api/replication/v1/repositories/libs/blobs/" + a.Digest + "?uid=" + uid
	for _, c := range []struct {
		key, path string
		hdr       map[string]string
		code      int
		ctype     string
	}{
		{key, "/api/replication/v1/info", nil, 200, "application/json"},
		{key, "/api/replication/v1/repositories", nil, 200, "application/json"},
		{key, "/api/replication/v1/repositories/libs", nil, 200, "application/json"},
		{key, "/api/replication/v1/repositories/libs/snapshot", nil, 200, "application/json"},
		{key, "/api/replication/v1/repositories/libs/feed?after=0", nil, 200, "application/json"},
		{key, "/api/replication/v1/repositories/libs/record?path=page.html&uid=" + uid, nil, 200, "application/json"},
		{key, "/api/replication/v1/repositories/libs/record?path=<script>&uid=" + uid, nil, 404, "application/json"},
		{key, "/api/replication/v1/repositories/<script>/feed", nil, 404, "application/json"},
		{key, "/api/replication/v1/repositories/libs/feed?after=<script>", nil, 400, "application/json"},
		{key, "/api/replication/v1/<script>", nil, 404, "application/json"},
		{key, "/api/replication/v1/repositories/libs/blobs/<script>?uid=" + uid, nil, 400, "application/json"},
		{"", "/api/replication/v1/<script>", nil, 401, "application/json"},
		{key, "/api/replication/v1/info", map[string]string{HeaderProtocol: "<script>"}, 400, "application/json"},
		{key, blobPath, map[string]string{"Range": "bytes=9999-"}, 416, "application/json"},
		{key, blobPath, nil, 200, "application/octet-stream"},
		{key, blobPath, map[string]string{"Range": "bytes=1-"}, 206, "application/octet-stream"},
	} {
		code, h, body := e.do(c.key, c.path, c.hdr)
		if code != c.code || h.Get("Content-Type") != c.ctype || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s: %d %q nosniff=%q, want %d %q nosniff", c.path, code, h.Get("Content-Type"),
				h.Get("X-Content-Type-Options"), c.code, c.ctype)
		}
		if c.ctype == "application/octet-stream" && h.Get("Content-Disposition") != "attachment" {
			t.Errorf("GET %s: Content-Disposition %q, want attachment", c.path, h.Get("Content-Disposition"))
		}
		if c.ctype == "application/json" && !json.Valid(body) {
			t.Errorf("GET %s: not JSON: %q", c.path, body)
		}
	}
}

// restricted is a database role that may not call pg_control_system() or pg_walfile_name(), as on some managed
// services.
type restricted struct{ *pgxpool.Pool }

type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

func (r restricted) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "pg_control_system") || strings.Contains(sql, "pg_walfile_name") {
		return errRow{errors.New("ERROR: permission denied for function (SQLSTATE 42501)")}
	}
	return r.Pool.QueryRow(ctx, sql, args...)
}

// The feed is bound to the database server it runs on: when the sequencer takes the lead on another server (a
// restore from a backup, a failover to a standby), seqs after the restored head would be handed out again, so it
// starts a new feed and every peer resyncs from a snapshot. Parts of the identity the role cannot read are not
// compared, and the node says so.
func TestFeedIdentity(t *testing.T) {
	e := newEnv(t)
	e.repo("libs", true, "dr")
	key := e.key("dr")
	e.follow(key, "libs")
	e.sequence()
	feedID := func() string {
		var id string
		if err := e.pool.QueryRow(ctx, "SELECT feed_id::text FROM replication_feed_state").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := feedID()
	if err := e.svc.CheckIdentity(ctx, e.pool); err != nil {
		t.Fatal(err)
	}
	var sys, tl, dbOID *int64
	if err := e.pool.QueryRow(ctx, "SELECT pg_system_id, pg_timeline, pg_database FROM replication_feed_state").
		Scan(&sys, &tl, &dbOID); err != nil || sys == nil || tl == nil || dbOID == nil {
		t.Fatalf("identity recorded: %v %v %v %v", sys, tl, dbOID, err)
	}
	if feedID() != first || testutil.ToFloat64(metrics.ReplicationIdentityUnverified) != 0 {
		t.Fatal("the first check changed the feed, or reports the identity unverified")
	}
	_, cursor := e.readAll(key, "libs", 0, "")
	restarts := testutil.ToFloat64(metrics.ReplicationFeedRestarts)

	for _, part := range []string{"pg_system_id", "pg_timeline", "pg_database"} {
		// The same server: nothing changes.
		if err := e.svc.CheckIdentity(ctx, e.pool); err != nil || feedID() != first {
			t.Fatalf("a check on the same server: %v, feed %s", err, feedID())
		}
		// As if the database came back on another server, or another timeline.
		if _, err := e.pool.Exec(ctx, "UPDATE replication_feed_state SET "+part+" = "+part+" + 1"); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.CheckIdentity(ctx, e.pool); err != nil {
			t.Fatal(err)
		}
		next := feedID()
		if next == first {
			t.Fatalf("%s changed: the feed was not started over", part)
		}
		first = next
		var body ErrorBody
		if code := e.get(key, fmt.Sprintf("/api/replication/v1/repositories/libs/feed?after=%d", cursor), &body); code != 410 ||
			body.Code != CodeSnapshotRequired || body.FeedID != next {
			t.Errorf("%s changed: the old cursor = %d %+v, want 410 snapshot_required on feed %s", part, code, body, next)
		}
		cursor = e.follow(key, "libs")
	}
	if got := testutil.ToFloat64(metrics.ReplicationFeedRestarts) - restarts; got != 3 {
		t.Errorf("feed restarts counted: %v, want 3", got)
	}

	// A role that cannot read the system identifier or the timeline: those are not compared (and not overwritten),
	// the database's OID still is, and the node reports the identity unverified.
	r := restricted{e.pool}
	if _, err := e.pool.Exec(ctx, "UPDATE replication_feed_state SET pg_timeline = pg_timeline + 1"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CheckIdentity(ctx, r); err != nil || feedID() != first {
		t.Fatalf("an unreadable part changed: %v, feed %s, want it unchanged", err, feedID())
	}
	if testutil.ToFloat64(metrics.ReplicationIdentityUnverified) != 1 {
		t.Error("the identity is not reported unverified")
	}
	if _, err := e.pool.Exec(ctx, "UPDATE replication_feed_state SET pg_database = pg_database + 1"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CheckIdentity(ctx, r); err != nil || feedID() == first {
		t.Fatalf("the database's OID changed under a restricted role: %v, the feed was not started over", err)
	}
	// Back with full access: the timeline recorded before differs, so the feed starts over once more.
	first = feedID()
	if err := e.svc.CheckIdentity(ctx, e.pool); err != nil || feedID() == first ||
		testutil.ToFloat64(metrics.ReplicationIdentityUnverified) != 0 {
		t.Fatalf("full access again: %v, feed %s", err, feedID())
	}
}

// Replication is turned on for a repository only once every live node writes the feed: during a rolling upgrade, a
// node of the earlier release would leave its uploads out of the feed, and drop local.replication (which it does not
// know) when it updates the repository.
func TestReplicationNeedsEveryNode(t *testing.T) {
	e := newEnv(t)
	on := e.repo("on", true, "dr")
	off := e.repo("off", false, "dr")
	node := func(id, version string, features []string, build string, seen string) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, `INSERT INTO nodes (id, version, commit, started_at, last_seen, features, features_build)
			VALUES ($1, $2, 'abc', now(), now() - $3::interval, $4, $5)
			ON CONFLICT (id) DO UPDATE SET version = excluded.version, last_seen = excluded.last_seen,
				features = excluded.features, features_build = excluded.features_build`,
			id, version, seen, features, build); err != nil {
			t.Fatal(err)
		}
	}
	enable := func() error {
		off.Local.Replication.Enabled = true
		_, err := e.repos.Update(ctx, "off", off)
		off.Local.Replication.Enabled = false
		return err
	}
	create := func() error {
		_, err := e.repos.Create(ctx, &repo.Repository{Name: "fresh", Format: "generic", Kind: repo.Local,
			Local: &repo.LocalConfig{Replication: &repo.Replication{Enabled: true}}})
		if err == nil {
			_ = e.repos.Delete(ctx, "fresh")
		}
		return err
	}
	node("new-node", "v2.0.0", []string{system.FeatureReplication}, "v2.0.0 abc", "0s")
	node("old-node", "v1.9.0", []string{}, "", "0s")
	for name, f := range map[string]func() error{"enable": enable, "create": create} {
		if err := f(); !errors.Is(err, httpx.ErrConflict) || !strings.Contains(err.Error(), "old-node (v1.9.0)") {
			t.Errorf("%s with a node of an earlier release: %v, want a conflict naming it", name, err)
		}
	}
	// A repository already replicated can still be changed.
	on.Description = "still replicated"
	if _, err := e.repos.Update(ctx, "on", on); err != nil {
		t.Errorf("updating a replicated repository: %v", err)
	}
	// An earlier release took over a row a newer build wrote: its features no longer count.
	node("old-node", "v2.0.0", []string{system.FeatureReplication}, "v2.0.0 abc", "0s")
	node("downgraded", "v1.9.0", []string{system.FeatureReplication}, "v2.0.0 abc", "0s")
	if err := enable(); !errors.Is(err, httpx.ErrConflict) || !strings.Contains(err.Error(), "downgraded") {
		t.Errorf("with a downgraded node: %v, want a conflict naming it", err)
	}
	// A node that stopped sending heartbeats does not count; with every live node on a build that replicates, it
	// can be turned on.
	node("downgraded", "v1.9.0", []string{}, "", "5 minutes")
	for name, f := range map[string]func() error{"enable": enable, "create": create} {
		if err := f(); err != nil {
			t.Errorf("%s with every live node replicating: %v", name, err)
		}
	}
}

// A short or odd key is refused like any other, and refusals are audited at most once per address per minute (with
// how many were not since), so made-up keys cannot flood the audit log.
func TestKeyRefusals(t *testing.T) {
	e := newEnv(t)
	e.svc.opts.Audit = audit.New(e.pool, nil)
	clock := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	e.svc.refusals.now = func() time.Time { return clock }
	for _, k := range []string{"syr_", "syr_x", "syr_\xff\xfe<script>", "syr_" + strings.Repeat("a", 43)} {
		if code := e.get(k, "/api/replication/v1/info", nil); code != 401 {
			t.Errorf("key %q: %d, want 401", k, code)
		}
	}
	refused := func() (n int, hints []string, suppressed []float64) {
		t.Helper()
		rows, err := e.pool.Query(ctx, `SELECT details FROM audit_log WHERE action = 'replication.key.refused' ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		ds, err := pgx.CollectRows(rows, pgx.RowTo[map[string]any])
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ds {
			hints = append(hints, fmt.Sprint(d["hint"]))
			if v, ok := d["refusedSinceLastEntry"].(float64); ok {
				suppressed = append(suppressed, v)
			}
		}
		return len(ds), hints, suppressed
	}
	if n, hints, _ := refused(); n != 1 || hints[0] != "syr_…" {
		t.Fatalf("audited %d refusals %v, want 1 within the minute", n, hints)
	}
	for range 50 {
		e.get("syr_"+strings.Repeat("b", 43), "/api/replication/v1/info", nil)
	}
	if n, _, _ := refused(); n != 1 {
		t.Errorf("audited %d refusals after 54 within a minute, want 1", n)
	}
	clock = clock.Add(refusalWindow)
	e.get("syr_"+strings.Repeat("c", 43), "/api/replication/v1/info", nil)
	if n, hints, suppressed := refused(); n != 2 || hints[1] != "syr_cccccc…" || len(suppressed) != 1 || suppressed[0] != 53 {
		t.Errorf("a minute later: %d entries %v, refused since %v; want a second entry counting the 53 not audited", n, hints, suppressed)
	}
	// Hints keep only plain characters.
	for secret, want := range map[string]string{"syr_\xff<a>": "syr_??a?…", "syr_ab<\"x": "syr_ab??x…", "syr_": "syr_…"} {
		if h := keyHint(secret); h != want {
			t.Errorf("keyHint(%q) = %q, want %q", secret, h, want)
		}
	}
}

// After a repository is deleted, a peer reads only its remaining rows that name it: rows written before the peer
// was granted the repository stay out of its reach.
func TestDeletedRepositoryRowsByPeer(t *testing.T) {
	e := newEnv(t)
	r := e.repo("libs", true, "dr")
	dr := e.key("dr")
	e.follow(dr, "libs")
	e.put(r, "before.txt", "1") // not sequenced yet: it gets a seq above the late peer's cursor
	r.Local.Replication.Peers = []string{"dr", "late"}
	if _, err := e.repos.Update(ctx, "libs", r); err != nil {
		t.Fatal(err)
	}
	late := e.key("late")
	from := e.follow(late, "libs")
	e.put(r, "after.txt", "2")
	if err := e.repos.Delete(ctx, "libs"); err != nil {
		t.Fatal(err)
	}
	e.sequence()
	paths := func(key string, after int64) []string {
		evs, _ := e.readAll(key, "libs", after, "")
		var out []string
		for _, ev := range evs {
			out = append(out, ev.Type+" "+ev.Path)
		}
		return out
	}
	if got, want := paths(late, from), []string{"repository.update ", "artifact.put after.txt", "repository.delete "}; !slices.Equal(got, want) {
		t.Errorf("the late peer read %v, want %v (not before.txt, written before it was granted)", got, want)
	}
	if got := paths(dr, 0); !slices.Contains(got, "artifact.put before.txt") || !slices.Contains(got, "repository.delete ") {
		t.Errorf("dr read %v, want every row", got)
	}
}
