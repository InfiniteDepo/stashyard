// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// fakeTarget records what it is asked to do.
type fakeTarget struct {
	mu      sync.Mutex
	puts    map[string][]string // key -> digests written, in order
	deletes map[string]int
	objects map[string]string // key -> digest now stored
	// fail, if set, is returned by every call.
	fail error
	// delay slows every Put, to widen races.
	delay time.Duration
	// block, if set, blocks Put until it is closed or the context ends; blocked counts the Puts that waited.
	block   chan struct{}
	blocked atomic.Int32
}

func newFakeTarget() *fakeTarget {
	return &fakeTarget{puts: map[string][]string{}, deletes: map[string]int{}, objects: map[string]string{}}
}

func (f *fakeTarget) Put(ctx context.Context, key string, r io.Reader, o Object) error {
	f.mu.Lock()
	fail, block, delay := f.fail, f.block, f.delay
	f.mu.Unlock()
	if fail != nil {
		return fail
	}
	if block != nil {
		f.blocked.Add(1)
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	time.Sleep(delay)
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return err
	}
	got := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if got != o.Digest || n != o.Size {
		return fmt.Errorf("fake target: got %s (%d bytes), want %s (%d)", got, n, o.Digest, o.Size)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts[key] = append(f.puts[key], got)
	f.objects[key] = got
	return nil
}

func (f *fakeTarget) Delete(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.deletes[key]++
	delete(f.objects, key)
	return nil
}

func (f *fakeTarget) setFail(err error) {
	f.mu.Lock()
	f.fail = err
	f.mu.Unlock()
}

// env is one database with a generic local repository whose export targets all write to fakes.
type env struct {
	t       *testing.T
	pool    *pgxpool.Pool
	repos   *repo.Store
	blobs   *blob.Store
	arts    *artifact.Store
	rp      *repo.Repository
	fakes   map[string]*fakeTarget // by target name
	options Options
}

func newEnv(t *testing.T, targets ...repo.ExportTarget) *env {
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
		blobs: blob.NewStore(pool, drv), fakes: map[string]*fakeTarget{}}
	e.arts = artifact.NewStore(pool, e.blobs, slog.New(slog.DiscardHandler))
	for _, tg := range targets {
		e.fakes[tg.Name] = newFakeTarget()
	}
	e.rp, err = e.repos.Create(context.Background(), &repo.Repository{Name: "files", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{AllowOverwrite: true, ExportTargets: targets}})
	if err != nil {
		t.Fatal(err)
	}
	e.options = Options{Workers: 4, Poll: 20 * time.Millisecond, Lease: 3 * time.Second, MaxAttempts: 3,
		BackoffBase: 10 * time.Millisecond, BackoffMax: 50 * time.Millisecond, ShutdownGrace: time.Second}
	// Uploads queue exports through a service that runs no workers: the tests start the workers.
	e.arts.SetHook(e.service("uploader", 0))
	return e
}

func fakeS3(name string, deletes bool) repo.ExportTarget {
	return repo.ExportTarget{Name: name, Type: repo.ExportS3, Bucket: "bucket-" + name, Region: "us-east-1",
		Endpoint: "http://127.0.0.1:1", Deletes: deletes}
}

// service returns a Service for node whose targets are the env's fakes.
func (e *env) service(node string, workers int) *Service {
	o := e.options
	o.NodeID, o.Workers = node, workers
	s := New(e.pool, e.repos, e.blobs, o)
	s.targets.build = func(_ context.Context, t repo.ExportTarget, _ repo.ExportSecrets) (Target, error) {
		return e.fakes[t.Name], nil
	}
	return s
}

// start runs s until the test ends, or until the returned function is called.
func (e *env) start(s *Service) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	e.t.Cleanup(stop)
	return stop
}

func (e *env) put(path, content string) string {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := e.arts.Put(ctx, e.rp.ID, path, u, artifact.PutOptions{Overwrite: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return a.Digest
}

func (e *env) count(where string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM export_outbox WHERE "+where).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// waitDrained waits until no export is pending.
func (e *env) waitDrained() {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for e.count("state <> 'failed'") > 0 {
		if time.Now().After(deadline) {
			e.t.Fatalf("exports still pending after 30s: %d", e.count("state <> 'failed'"))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// exportsRise waits up to 5s for stashyard_exports_total{result} to rise by want from before, and returns how much
// it rose. A worker counts an export just after it records the outcome, so the counter can trail waitDrained (or any
// wait on the outbox's rows) by a moment; callers still assert the exact rise.
func exportsRise(result string, before float64, want int) float64 {
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := testutil.ToFloat64(metrics.Exports.WithLabelValues(result)) - before
		if got >= float64(want) || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOutboxRowsCommitWithTheChange(t *testing.T) {
	e := newEnv(t, fakeS3("all", false), fakeS3("mirror", true))
	ctx := context.Background()
	e.put("a/one.txt", "one")
	if n := e.count("op = 'put' AND path = 'a/one.txt'"); n != 2 {
		t.Fatalf("an upload queued %d exports, want one per target (2)", n)
	}
	// An overwrite queues the new content (the older exports are superseded).
	e.put("a/one.txt", "one, again")
	if n := e.count("op = 'put' AND path = 'a/one.txt'"); n != 4 {
		t.Fatalf("an overwrite queued %d exports in all, want 4", n)
	}
	// The same file again (a client retrying an upload whose commit it never saw acknowledged) changes nothing and
	// queues nothing.
	e.put("a/one.txt", "one, again")
	if n := e.count("op = 'put' AND path = 'a/one.txt'"); n != 4 {
		t.Fatalf("an identical upload queued %d exports in all, want still 4", n)
	}
	// A deletion goes only to the target with deletes set.
	if err := e.arts.Delete(ctx, e.rp.ID, "a/one.txt"); err != nil {
		t.Fatal(err)
	}
	if n := e.count("op = 'delete'"); n != 1 || e.count("op = 'delete' AND target = 'mirror'") != 1 {
		t.Fatalf("a deletion queued %d exports, want 1 for the target with deletes", n)
	}

	// An upload refused by a legal hold rolls back its exports with it.
	e.put("held.txt", "v1")
	if _, err := e.arts.SetLegalHold(ctx, e.rp.ID, "held.txt", true); err != nil {
		t.Fatal(err)
	}
	before := e.count("path = 'held.txt'")
	u, err := e.blobs.Ingest(ctx, strings.NewReader("v2"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.Put(ctx, e.rp.ID, "held.txt", u, artifact.PutOptions{Overwrite: true}); !errors.Is(err, artifact.ErrHeld) {
		t.Fatalf("overwrite of a held file: %v", err)
	}
	if after := e.count("path = 'held.txt'"); after != before {
		t.Fatalf("a rolled-back upload left %d exports queued", after-before)
	}

	// When queueing the exports fails, the upload fails and is not visible: no committed upload goes unexported.
	if _, err := e.pool.Exec(ctx, `CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN IF NEW.path = 'boom.txt' THEN RAISE EXCEPTION 'outbox refused'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER refuse BEFORE INSERT ON export_outbox FOR EACH ROW EXECUTE FUNCTION refuse()`); err != nil {
		t.Fatal(err)
	}
	u, err = e.blobs.Ingest(ctx, strings.NewReader("boom"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.Put(ctx, e.rp.ID, "boom.txt", u, artifact.PutOptions{}); err == nil {
		t.Fatal("the upload succeeded although its exports could not be queued")
	}
	if _, err := e.arts.Get(ctx, e.rp.ID, "boom.txt"); !errors.Is(err, artifact.ErrNotFound) {
		t.Fatalf("the upload whose exports could not be queued is visible: %v", err)
	}
	if err := e.arts.Delete(ctx, e.rp.ID, "a/two.txt"); !errors.Is(err, artifact.ErrNotFound) {
		t.Fatalf("delete of a missing file: %v", err)
	}
}

func TestOtherRepositoriesQueueNothing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	rp, err := e.repos.Create(ctx, &repo.Repository{Name: "remote", Format: "generic", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://registry.example.org/files"}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.blobs.Ingest(ctx, strings.NewReader("cached"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.Put(ctx, rp.ID, "f.txt", u, artifact.PutOptions{Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	e.put("f.txt", "local without targets")
	if n := e.count("true"); n != 0 {
		t.Fatalf("%d exports queued for repositories without targets", n)
	}
}

// TestExactlyOnceAcrossNodes runs two nodes' workers on one database against many queued exports: each is
// exported exactly once.
func TestExactlyOnceAcrossNodes(t *testing.T) {
	e := newEnv(t, fakeS3("t", false))
	e.fakes["t"].delay = 2 * time.Millisecond
	const files = 150
	want := map[string]string{}
	for i := range files {
		p := fmt.Sprintf("f/%03d.bin", i)
		want[p] = e.put(p, fmt.Sprintf("content %d", i))
	}
	before := testutil.ToFloat64(metrics.Exports.WithLabelValues("succeeded"))
	e.start(e.service("node-a", 8))
	e.start(e.service("node-b", 8))
	e.waitDrained()
	f := e.fakes["t"]
	f.mu.Lock()
	defer f.mu.Unlock()
	for p, d := range want {
		if got := f.puts[p]; len(got) != 1 || got[0] != d {
			t.Errorf("%s exported %d times (%v), want once", p, len(got), got)
		}
	}
	if len(f.puts) != files {
		t.Errorf("%d files exported, want %d", len(f.puts), files)
	}
	if got := exportsRise("succeeded", before, files); got != files {
		t.Errorf("stashyard_exports_total{result=\"succeeded\"} rose by %v, want %d", got, files)
	}
}

// TestNodeDiesMidExport: a node claims an export and dies without a word; once its lease expires another node
// exports the file.
func TestNodeDiesMidExport(t *testing.T) {
	e := newEnv(t, fakeS3("t", false))
	e.options.Lease = 500 * time.Millisecond
	digest := e.put("crash.txt", "exported by the survivor")

	dying := e.service("node-dying", 1)
	r, ok, err := dying.claim(context.Background())
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if r.Path != "crash.txt" {
		t.Fatalf("claimed %s", r.Path)
	}
	// node-dying never exports, heartbeats or releases: it is gone.
	e.start(e.service("node-survivor", 2))
	e.waitDrained()
	f := e.fakes["t"]
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := f.puts["crash.txt"]; len(got) != 1 || got[0] != digest {
		t.Fatalf("crash.txt exported %v, want once with %s", got, digest)
	}
}

// TestChangesOfOneFileInOrder: an upload and an overwrite queued before any export end with the newest content at
// the targets, and an upload, an overwrite and a deletion with the file deleted at a target with deletes and
// never written at one without (it was gone before its export ran); superseded changes are skipped.
func TestChangesOfOneFileInOrder(t *testing.T) {
	e := newEnv(t, fakeS3("mirror", true), fakeS3("archive", false))
	e.put("doc.txt", "v1")
	e.put("doc.txt", "v2")
	if err := e.arts.Delete(context.Background(), e.rp.ID, "doc.txt"); err != nil {
		t.Fatal(err)
	}
	e.put("kept.txt", "v1")
	v2 := e.put("kept.txt", "v2")
	e.start(e.service("node-a", 4))
	e.start(e.service("node-b", 4))
	e.waitDrained()
	m, a := e.fakes["mirror"], e.fakes["archive"]
	if _, ok := m.objects["doc.txt"]; ok || len(m.puts["doc.txt"]) != 0 || len(a.puts["doc.txt"]) != 0 {
		t.Errorf("a file deleted before its exports ran was written: mirror %v, archive %v", m.puts["doc.txt"],
			a.puts["doc.txt"])
	}
	for name, f := range map[string]*fakeTarget{"mirror": m, "archive": a} {
		if got := f.puts["kept.txt"]; len(got) != 1 || got[0] != v2 {
			t.Errorf("%s got %v for kept.txt, want only the newest content %s", name, got, v2)
		}
	}
}

func TestRetriesThenFailsAndRetryAPI(t *testing.T) {
	e := newEnv(t, fakeS3("t", false))
	f := e.fakes["t"]
	f.setFail(errors.New("503 Service Unavailable: the target is down"))
	digest := e.put("x.txt", "x")
	failed := testutil.ToFloat64(metrics.Exports.WithLabelValues("failed"))
	retries := testutil.ToFloat64(metrics.Exports.WithLabelValues("retry"))
	s := e.service("node-a", 2)
	stop := e.start(s)
	deadline := time.Now().Add(20 * time.Second)
	for e.count("state = 'failed'") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("export not marked failed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := exportsRise("retry", retries, e.options.MaxAttempts-1); got != float64(e.options.MaxAttempts-1) {
		t.Errorf("%v retries, want %d", got, e.options.MaxAttempts-1)
	}
	if got := exportsRise("failed", failed, 1); got != 1 {
		t.Errorf("failed counter rose by %v, want 1", got)
	}
	st, err := s.Status(context.Background(), e.rp.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if st.Failed != 1 || st.Pending != 0 || len(st.FailedExports) != 1 || st.LastErrorAt == nil ||
		!strings.Contains(st.LastError, "the target is down") || st.FailedExports[0].Attempts != e.options.MaxAttempts {
		t.Fatalf("status %+v", st)
	}
	// The failed row keeps its content from garbage collection, even with no artifact left referring to it (put
	// back afterwards).
	if _, err := e.pool.Exec(context.Background(), "CREATE TABLE saved AS SELECT * FROM artifacts; DELETE FROM artifacts"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.blobs.GC(context.Background(), blob.GCOptions{Grace: -time.Hour}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.blobs.Exists(context.Background(), digest); err != nil || !ok {
		t.Fatalf("GC collected the content of a failed export: %v %v", ok, err)
	}
	if _, err := e.pool.Exec(context.Background(), "INSERT INTO artifacts OVERRIDING SYSTEM VALUE SELECT * FROM saved"); err != nil {
		t.Fatal(err)
	}

	// The target recovers; a retry exports the file.
	stop()
	f.setFail(nil)
	if n, err := s.Retry(context.Background(), e.rp.ID, []int64{st.FailedExports[0].ID + 1000}); err != nil || n != 0 {
		t.Fatalf("retry of another id: %d %v", n, err)
	}
	if n, err := s.Retry(context.Background(), e.rp.ID, nil); err != nil || n != 1 {
		t.Fatalf("retry: %d %v", n, err)
	}
	e.start(e.service("node-b", 2))
	e.waitDrained()
	if got := f.objects["x.txt"]; got != digest {
		t.Fatalf("after the retry the target has %q", got)
	}
	if e.count("true") != 0 {
		t.Fatal("rows left after a successful retry")
	}
}

func TestPermanentErrorFailsAtOnce(t *testing.T) {
	e := newEnv(t, fakeS3("t", false))
	e.fakes["t"].setFail(permanent{errors.New("InvalidAccessKeyId: the key does not exist")})
	e.put("y.txt", "y")
	e.start(e.service("node-a", 1))
	deadline := time.Now().Add(10 * time.Second)
	for e.count("state = 'failed'") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("not failed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var attempts int
	var msg string
	if err := e.pool.QueryRow(context.Background(), "SELECT attempts, last_error FROM export_outbox").Scan(&attempts, &msg); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || !strings.Contains(msg, "export target t (s3 bucket bucket-t): InvalidAccessKeyId") {
		t.Fatalf("attempts %d, error %q", attempts, msg)
	}
}

func TestShutdownReleasesRunningExports(t *testing.T) {
	e := newEnv(t, fakeS3("t", false))
	e.options.ShutdownGrace = 50 * time.Millisecond
	f := e.fakes["t"]
	f.block = make(chan struct{})
	e.put("slow.txt", "slow")
	stop := e.start(e.service("node-a", 1))
	deadline := time.Now().Add(10 * time.Second)
	for e.count("state = 'running'") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("not claimed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	var state string
	var attempts int
	if err := e.pool.QueryRow(context.Background(), "SELECT state, attempts FROM export_outbox").Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != "pending" || attempts != 0 {
		t.Fatalf("after shutdown the export is %s with %d attempts, want pending with 0", state, attempts)
	}
	close(f.block)
	e.start(e.service("node-b", 1))
	e.waitDrained()
}

func TestRemovedTargetDropsItsExports(t *testing.T) {
	e := newEnv(t, fakeS3("keep", false), fakeS3("gone", false))
	e.put("z.txt", "z")
	rp := e.rp.Clone()
	rp.Local.ExportTargets = rp.Local.ExportTargets[:1]
	if _, err := e.repos.Update(context.Background(), rp.Name, rp); err != nil {
		t.Fatal(err)
	}
	if n := e.count("target = 'gone'"); n != 0 {
		t.Fatalf("%d exports left for a removed target", n)
	}
	e.start(e.service("node-a", 1))
	e.waitDrained()
	if len(e.fakes["keep"].puts) != 1 || len(e.fakes["gone"].puts) != 0 {
		t.Fatal("wrong targets exported")
	}
}

func TestBackoff(t *testing.T) {
	for attempt, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second, 10: time.Minute, 100: time.Minute} {
		for range 50 {
			d := Backoff(attempt, time.Second, time.Minute)
			if d < want/2 || d > want {
				t.Fatalf("Backoff(%d) = %v, want within [%v, %v]", attempt, d, want/2, want)
			}
		}
	}
	seen := map[time.Duration]bool{}
	for range 50 {
		seen[Backoff(5, time.Second, time.Hour)] = true
	}
	if len(seen) < 10 {
		t.Fatalf("Backoff has too little jitter: %d distinct values", len(seen))
	}
}
