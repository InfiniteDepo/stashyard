// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

const testSecret = "s3cr3t-signing-key-for-tests"

// received is one request the receiver accepted or refused.
type received struct {
	Delivery string
	Event    string
	Payload  map[string]any
	Status   int
}

// receiver is an HTTP endpoint that checks every request's signature the way docs/how-to/webhooks.md tells
// receivers to, and records what it got.
type receiver struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex
	got []received
	// fail answers 500 to the first fail[deliveryID] attempts of a delivery; failAll to every attempt.
	fail    map[string]int
	failAll bool
	// failFirst answers 500 to the first attempt of every delivery whose payload path is failFirst.
	failFirst string
	attempts  map[string]int
	delay     time.Duration
	badSigs   int
}

func newReceiver(t *testing.T) *receiver {
	rc := &receiver{t: t, fail: map[string]int{}, attempts: map[string]int{}}
	rc.srv = httptest.NewServer(http.HandlerFunc(rc.serve))
	t.Cleanup(rc.srv.Close)
	return rc
}

// verify is the receiver-side check: recompute the HMAC over timestamp, delivery id and body, compare in
// constant time, and refuse old timestamps.
func verify(secretText string, h http.Header, body []byte) error {
	ts, err := strconv.ParseInt(h.Get(HeaderTimestamp), 10, 64)
	if err != nil {
		return errors.New("no timestamp")
	}
	if d := time.Since(time.Unix(ts, 0)); d > 5*time.Minute || d < -5*time.Minute {
		return errors.New("stale timestamp")
	}
	m := hmac.New(sha256.New, []byte(secretText))
	fmt.Fprintf(m, "%d.%s.", ts, h.Get(HeaderDelivery))
	m.Write(body)
	want := "sha256=" + hex.EncodeToString(m.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(h.Get(HeaderSignature))) {
		return errors.New("bad signature")
	}
	return nil
}

func (rc *receiver) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
		!strings.HasPrefix(r.Header.Get("User-Agent"), "Stashyard-Webhook/") {
		rc.t.Errorf("unexpected request: %s %v", r.Method, r.Header)
	}
	if err := verify(testSecret, r.Header, body); err != nil {
		rc.mu.Lock()
		rc.badSigs++
		rc.mu.Unlock()
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	var p map[string]any
	if err := json.Unmarshal(body, &p); err != nil {
		rc.t.Errorf("payload is not JSON: %s", body)
	}
	if r.Header.Get(HeaderEvent) != p["event"] {
		rc.t.Errorf("%s %q, payload event %q", HeaderEvent, r.Header.Get(HeaderEvent), p["event"])
	}
	id := r.Header.Get(HeaderDelivery)
	rc.mu.Lock()
	rc.attempts[id]++
	n := rc.attempts[id]
	status := http.StatusNoContent
	path := ""
	if d, ok := p["data"].(map[string]any); ok {
		path, _ = d["path"].(string)
	}
	if rc.failAll || n <= rc.fail[id] || (rc.failFirst != "" && path == rc.failFirst && n == 1) {
		status = http.StatusInternalServerError
	}
	rc.got = append(rc.got, received{Delivery: id, Event: r.Header.Get(HeaderEvent), Payload: p, Status: status})
	delay := rc.delay
	rc.mu.Unlock()
	time.Sleep(delay)
	w.WriteHeader(status)
}

func (rc *receiver) snapshot() []received {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]received(nil), rc.got...)
}

// delivered returns the successful requests.
func (rc *receiver) delivered() []received {
	var out []received
	for _, g := range rc.snapshot() {
		if g.Status < 300 {
			out = append(out, g)
		}
	}
	return out
}

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	box   *secret.Box
	repos *repo.Store
	blobs *blob.Store
	arts  *artifact.Store
	rp    *repo.Repository
	opts  Options
	// emitter queues deliveries and runs no workers.
	emitter *Service
}

func testBox(t *testing.T) *secret.Box {
	box, err := secret.NewBox(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32)))
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// loopback allows the test receivers, which listen on loopback addresses.
var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := dbtest.New(t)
	drv, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	box := testBox(t)
	e := &env{t: t, pool: pool, box: box, repos: repo.NewStore(pool, box, nil, func(string) bool { return true }),
		blobs: blob.NewStore(pool, drv)}
	e.arts = artifact.NewStore(pool, e.blobs, slog.New(slog.DiscardHandler))
	e.rp, err = e.repos.Create(context.Background(), &repo.Repository{Name: "files", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{AllowOverwrite: true}})
	if err != nil {
		t.Fatal(err)
	}
	e.opts = Options{Workers: 4, Poll: 20 * time.Millisecond, Lease: 3 * time.Second, Timeout: 5 * time.Second,
		MaxAttempts: 3, BackoffBase: 10 * time.Millisecond, BackoffMax: 50 * time.Millisecond,
		ShutdownGrace: time.Second, AllowedNetworks: loopback, RepositoryAllowedNetworks: loopback}
	e.emitter = e.service("uploader", 0)
	e.arts.SetHook(e.emitter)
	return e
}

func (e *env) service(node string, workers int) *Service {
	o := e.opts
	o.NodeID, o.Workers = node, workers
	return New(e.pool, e.box, o)
}

func (e *env) start(s *Service) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	e.t.Cleanup(stop)
	return stop
}

func (e *env) hook(repoID int64, url string, events ...string) *Webhook {
	e.t.Helper()
	if len(events) == 0 {
		events = []string{AllEvents}
	}
	w, _, err := e.emitter.Create(context.Background(), repoID, Input{URL: url, Events: events, Secret: testSecret}, "admin")
	if err != nil {
		e.t.Fatal(err)
	}
	return w
}

func (e *env) put(path, content string) {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.arts.Put(ctx, e.rp.ID, path, u, artifact.PutOptions{Overwrite: true, UploadedBy: "alice"}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) count(where string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM webhook_deliveries WHERE "+where).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// waitDone waits until no delivery is pending or running.
func (e *env) waitDone() {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for e.count("state IN ('pending', 'running')") > 0 {
		if time.Now().After(deadline) {
			e.t.Fatalf("deliveries still pending after 30s: %d", e.count("state IN ('pending', 'running')"))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSignedDeliveriesOfArtifactEvents(t *testing.T) {
	e := newEnv(t)
	rc := newReceiver(t)
	e.hook(e.rp.ID, rc.srv.URL+"/hook?token=abc")
	e.start(e.service("node-a", 2))

	e.put("a/one.txt", "one")
	e.waitDone()
	e.put("a/one.txt", "two")
	e.waitDone()
	if err := e.arts.Delete(context.Background(), e.rp.ID, "a/one.txt"); err != nil {
		t.Fatal(err)
	}
	e.waitDone()

	got := rc.delivered()
	if rc.badSigs != 0 || len(got) != 3 {
		t.Fatalf("got %d deliveries (%d with bad signatures): %+v", len(got), rc.badSigs, got)
	}
	for i, want := range []string{ArtifactUploaded, ArtifactOverwritten, ArtifactDeleted} {
		p := got[i].Payload
		data, _ := p["data"].(map[string]any)
		if got[i].Event != want || p["repository"] != "files" || data["path"] != "a/one.txt" || p["id"] == "" ||
			p["occurredAt"] == nil {
			t.Errorf("delivery %d: %s %v, want %s of files/a/one.txt", i, got[i].Event, p, want)
		}
		if want != ArtifactDeleted && (data["uploadedBy"] != "alice" || !strings.HasPrefix(data["digest"].(string), "sha256:")) {
			t.Errorf("delivery %d data: %v", i, data)
		}
	}
	if got[0].Delivery == got[1].Delivery {
		t.Error("two deliveries share a delivery id")
	}
}

// TestSignature pins the signed string: a receiver computing HMAC-SHA256 over "<timestamp>.<delivery>.<body>"
// independently gets the same value.
func TestSignature(t *testing.T) {
	body := []byte(`{"event":"artifact.uploaded"}`)
	m := hmac.New(sha256.New, []byte("key-0123456789abcdef"))
	m.Write([]byte("1700000000.6f1c1c5e-0000-4000-8000-000000000000." + string(body)))
	want := "sha256=" + hex.EncodeToString(m.Sum(nil))
	if got := Sign("key-0123456789abcdef", 1700000000, "6f1c1c5e-0000-4000-8000-000000000000", body); got != want {
		t.Fatalf("Sign = %s, want %s", got, want)
	}
	// A replay with another timestamp, or another delivery's id, does not verify.
	if Sign("key-0123456789abcdef", 1700000001, "6f1c1c5e-0000-4000-8000-000000000000", body) == want ||
		Sign("key-0123456789abcdef", 1700000000, "6f1c1c5e-0000-4000-8000-000000000001", body) == want {
		t.Fatal("the signature does not cover the timestamp and delivery id")
	}
}

func TestDeliveriesCommitWithTheChange(t *testing.T) {
	e := newEnv(t)
	e.hook(e.rp.ID, "https://registry.example.org/hook")
	e.hook(0, "https://registry.example.org/global", ArtifactUploaded)
	ctx := context.Background()
	e.put("x.txt", "x")
	if n := e.count("event = 'artifact.uploaded'"); n != 2 {
		t.Fatalf("an upload queued %d deliveries, want one per webhook (2)", n)
	}
	// Both webhooks' deliveries carry the same event id.
	var ids int
	if err := e.pool.QueryRow(ctx, "SELECT count(DISTINCT payload->>'id') FROM webhook_deliveries").Scan(&ids); err != nil || ids != 1 {
		t.Fatalf("event ids: %d, %v", ids, err)
	}
	// A rolled-back change queues nothing.
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.emitter.InTx(ctx, tx, artifact.Change{RepositoryID: e.rp.ID, Path: "y.txt", Digest: "sha256:00"}); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback(ctx)
	if n := e.count("payload->'data'->>'path' = 'y.txt'"); n != 0 {
		t.Fatalf("a rolled-back change left %d deliveries", n)
	}
	// A refused upload (the path exists and overwriting is off) queues nothing either.
	u, err := e.blobs.Ingest(ctx, strings.NewReader("other"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.Put(ctx, e.rp.ID, "x.txt", u, artifact.PutOptions{}); !errors.Is(err, artifact.ErrExists) {
		t.Fatalf("put over x.txt: %v", err)
	}
	if n := e.count("true"); n != 2 {
		t.Fatalf("a refused upload queued deliveries: %d rows", n)
	}
	// Disabled webhooks and webhooks of other repositories get nothing; nor do remote repositories' caches.
	other, err := e.repos.Create(ctx, &repo.Repository{Name: "other", Format: "generic", Kind: repo.Local, Local: &repo.LocalConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	off := false
	h := e.hook(other.ID, "https://registry.example.org/other")
	if _, err := e.emitter.Update(ctx, Scope{RepositoryID: other.ID}, h.ID, Input{URL: h.URL, Events: h.Events, Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	u, err = e.blobs.Ingest(ctx, strings.NewReader("o"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.arts.Put(ctx, other.ID, "o.txt", u, artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if n := e.count("webhook_id = " + strconv.FormatInt(h.ID, 10)); n != 0 {
		t.Fatalf("a disabled webhook got %d deliveries", n)
	}
}

func TestGlobalOnlyEvents(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.hook(e.rp.ID, "https://registry.example.org/repo")
	g := e.hook(0, "https://registry.example.org/global", UserDisabled, ReleaseCreated)
	if err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error { return e.emitter.UserDisabledTx(ctx, tx, "bob") }); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
		return e.emitter.ReleaseCreatedTx(ctx, tx, e.rp.ID, ReleaseData{Name: "1.0", Artifacts: []string{}})
	}); err != nil {
		t.Fatal(err)
	}
	if n := e.count("webhook_id = " + strconv.FormatInt(g.ID, 10)); n != 2 {
		t.Fatalf("the global webhook got %d deliveries, want 2", n)
	}
	if n := e.count("event = 'user.disabled' AND webhook_id <> " + strconv.FormatInt(g.ID, 10)); n != 0 {
		t.Fatal("a repository webhook got user.disabled")
	}
	if n := e.count("event = 'release.created'"); n != 2 {
		t.Fatalf("release.created went to %d webhooks, want the repository's and the global one", n)
	}
	if _, _, err := e.emitter.Create(ctx, e.rp.ID, Input{URL: "https://registry.example.org/x", Events: []string{UserDisabled},
		Secret: testSecret}, ""); !errors.Is(err, httpx.ErrBadRequest) {
		t.Fatalf("a repository webhook for user.disabled: %v", err)
	}
}

func TestRetriesWithBackoffThenSucceeds(t *testing.T) {
	e := newEnv(t)
	rc := newReceiver(t)
	h := e.hook(e.rp.ID, rc.srv.URL)
	e.put("r.txt", "r")
	var id string
	if err := e.pool.QueryRow(context.Background(), "SELECT delivery_id::text FROM webhook_deliveries").Scan(&id); err != nil {
		t.Fatal(err)
	}
	rc.mu.Lock()
	rc.fail[id] = 2
	rc.mu.Unlock()
	e.start(e.service("node-a", 1))
	e.waitDone()
	got := rc.snapshot()
	if len(got) != 3 || got[0].Delivery != id || got[2].Delivery != id || got[2].Status != http.StatusNoContent {
		t.Fatalf("attempts: %+v", got)
	}
	log, err := e.emitter.Deliveries(context.Background(), h.ID, 10, 0)
	if err != nil || len(log) != 1 {
		t.Fatalf("log: %v, %v", log, err)
	}
	d := log[0]
	if d.State != "succeeded" || d.Attempts != 3 || d.ResponseStatus == nil || *d.ResponseStatus != 204 ||
		d.LastError != "" || d.DeliveredAt == nil {
		t.Fatalf("log entry: %+v", d)
	}
}

func TestFailsAfterLastAttemptThenRedelivers(t *testing.T) {
	e := newEnv(t)
	rc := newReceiver(t)
	rc.failAll = true
	h := e.hook(e.rp.ID, rc.srv.URL+"/p/sekret-path-token?sig=sekret-query")
	e.put("f.txt", "f")
	e.start(e.service("node-a", 1))
	e.waitDone()
	ctx := context.Background()
	log, err := e.emitter.Deliveries(ctx, h.ID, 10, 0)
	if err != nil || len(log) != 1 {
		t.Fatalf("log: %v, %v", log, err)
	}
	first := log[0]
	if first.State != "failed" || first.Attempts != e.opts.MaxAttempts || *first.ResponseStatus != 500 ||
		!strings.Contains(first.LastError, "500") {
		t.Fatalf("failed delivery: %+v", first)
	}
	// Redelivering a pending delivery is refused; a finished one is queued as a new delivery.
	e.put("g.txt", "g")
	pending, err := e.emitter.Deliveries(ctx, h.ID, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if pending[0].State == "pending" {
		if _, err := e.emitter.Redeliver(ctx, h.ID, pending[0].ID); !errors.Is(err, httpx.ErrConflict) {
			t.Errorf("redeliver a pending delivery: %v", err)
		}
	}
	e.waitDone()
	rc.mu.Lock()
	rc.failAll = false
	rc.mu.Unlock()
	newID, err := e.emitter.Redeliver(ctx, h.ID, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.emitter.Redeliver(ctx, h.ID+1000, first.ID); !errors.Is(err, httpx.ErrNotFound) {
		t.Errorf("redeliver through another webhook: %v", err)
	}
	e.waitDone()
	log, err = e.emitter.Deliveries(ctx, h.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var re *Delivery
	for _, d := range log {
		if d.ID == newID {
			re = d
		}
	}
	if re == nil || re.State != "succeeded" || re.RedeliveryOf == nil || *re.RedeliveryOf != first.ID ||
		re.DeliveryID == first.DeliveryID || !bytes.Equal(re.Payload, first.Payload) {
		t.Fatalf("redelivery: %+v (first %+v)", re, first)
	}
	// The list and Get carry the newest delivery: the redelivery, which succeeded.
	list, err := e.emitter.List(ctx, Scope{RepositoryID: e.rp.ID})
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v, %v", list, err)
	}
	last := list[0].LastDelivery
	if last == nil || last.ID != newID || last.State != "succeeded" || last.ResponseStatus == nil ||
		*last.ResponseStatus/100 != 2 || last.At.IsZero() {
		t.Fatalf("last delivery: %+v", last)
	}
	// A webhook without deliveries has none.
	quiet := e.hook(e.rp.ID, rc.srv.URL+"/quiet", ArtifactDeleted)
	if got, err := e.emitter.Get(ctx, Scope{RepositoryID: e.rp.ID}, quiet.ID); err != nil || got.LastDelivery != nil {
		t.Fatalf("a webhook without deliveries: %+v, %v", got, err)
	}
}

// TestOrderPerResource: the deliveries of one file reach a webhook in the order of its changes, even with many
// workers and a failed attempt in the middle; other files are not held up.
func TestOrderPerResource(t *testing.T) {
	e := newEnv(t)
	rc := newReceiver(t)
	rc.delay = 5 * time.Millisecond
	rc.failFirst = "f1.txt" // every change of f1.txt fails once, so its later changes must wait for each retry
	e.hook(e.rp.ID, rc.srv.URL)
	const files, changes = 4, 6
	for i := range changes {
		for f := range files {
			e.put(fmt.Sprintf("f%d.txt", f), fmt.Sprintf("v%d", i))
		}
	}
	e.start(e.service("node-a", 4))
	e.start(e.service("node-b", 4))
	e.waitDone()
	seen := map[string][]string{} // path -> digests in delivery order
	for _, g := range rc.delivered() {
		d := g.Payload["data"].(map[string]any)
		seen[d["path"].(string)] = append(seen[d["path"].(string)], d["digest"].(string))
	}
	for f := range files {
		path := fmt.Sprintf("f%d.txt", f)
		rows, err := e.pool.Query(context.Background(), `SELECT payload->'data'->>'digest' FROM webhook_deliveries
			WHERE payload->'data'->>'path' = $1 ORDER BY id`, path)
		if err != nil {
			t.Fatal(err)
		}
		want, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(seen[path], ",") != strings.Join(want, ",") {
			t.Errorf("%s delivered in the order\n%v, want\n%v", path, seen[path], want)
		}
	}
}

// TestExactlyOnceAcrossNodes: two nodes claim from one outbox; with a healthy receiver every delivery is made
// exactly once.
func TestExactlyOnceAcrossNodes(t *testing.T) {
	e := newEnv(t)
	rc := newReceiver(t)
	rc.delay = 2 * time.Millisecond
	e.hook(e.rp.ID, rc.srv.URL)
	e.hook(0, rc.srv.URL)
	const n = 60
	for i := range n {
		e.put(fmt.Sprintf("p%d.txt", i), "x")
	}
	e.start(e.service("node-a", 4))
	e.start(e.service("node-b", 4))
	e.waitDone()
	count := map[string]int{}
	for _, g := range rc.snapshot() {
		count[g.Delivery]++
	}
	if len(count) != 2*n {
		t.Fatalf("%d distinct deliveries, want %d", len(count), 2*n)
	}
	for id, c := range count {
		if c != 1 {
			t.Errorf("delivery %s made %d times", id, c)
		}
	}
	if k := e.count("state = 'succeeded' AND attempts = 1"); k != 2*n {
		t.Errorf("%d deliveries succeeded at the first attempt, want %d", k, 2*n)
	}
}

// TestNodeDiesMidDelivery: a node that claimed a delivery and died loses it when its lease runs out, and another
// node makes it, with the same delivery id.
func TestNodeDiesMidDelivery(t *testing.T) {
	e := newEnv(t)
	e.opts.Lease = time.Second
	rc := newReceiver(t)
	e.hook(e.rp.ID, rc.srv.URL)
	e.put("d.txt", "d")
	dead := e.service("node-dying", 0)
	c, ok, err := dead.claim(context.Background())
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	// node-dying never delivers, heartbeats or releases: it is gone.
	start := time.Now()
	e.start(e.service("node-b", 1))
	e.waitDone()
	if time.Since(start) < 500*time.Millisecond {
		t.Errorf("taken over after %v, before the lease ran out", time.Since(start))
	}
	got := rc.delivered()
	if len(got) != 1 || got[0].Delivery != c.DeliveryID {
		t.Fatalf("delivered %+v, want %s once", got, c.DeliveryID)
	}
	if k := e.count("state = 'succeeded' AND attempts = 2"); k != 1 {
		t.Fatalf("succeeded at attempt 2: %d", k)
	}
}

// TestStaleResultDoesNotOverwrite: a node whose lease ran out, and whose delivery another node then made, must
// not record its own late result over the other node's.
func TestStaleResultDoesNotOverwrite(t *testing.T) {
	e := newEnv(t)
	rc := newReceiver(t)
	e.hook(e.rp.ID, rc.srv.URL)
	e.put("s.txt", "s")
	ctx := context.Background()
	slow := e.service("node-slow", 0)
	c, ok, err := slow.claim(ctx)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := e.pool.Exec(ctx, "UPDATE webhook_deliveries SET locked_until = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	fast := e.service("node-fast", 0)
	c2, ok, err := fast.claim(ctx)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	fast.run(ctx, c2)
	log := slog.New(slog.DiscardHandler)
	slow.fail(c, result{status: 500}, errors.New("late failure"), log)
	slow.retry(c, result{status: 500}, errors.New("late failure"), log)
	slow.release(c, log)
	if k := e.count("state = 'succeeded' AND last_error IS NULL AND response_status = 204"); k != 1 {
		var st, le string
		_ = e.pool.QueryRow(ctx, "SELECT state, coalesce(last_error, '') FROM webhook_deliveries").Scan(&st, &le)
		t.Fatalf("a stale result overwrote the delivery: state %s, error %q", st, le)
	}
}

// TestShutdownReleases: a delivery running when the node stops past its grace period is released for another
// node, and does not count as an attempt.
func TestShutdownReleases(t *testing.T) {
	e := newEnv(t)
	e.opts.ShutdownGrace = 100 * time.Millisecond
	e.opts.Timeout = time.Minute
	block := make(chan struct{})
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(block) })
	e.hook(e.rp.ID, srv.URL)
	e.put("b.txt", "b")
	stop := e.start(e.service("node-a", 1))
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the delivery did not start")
	}
	stop()
	if k := e.count("state = 'pending' AND attempts = 0 AND locked_by IS NULL"); k != 1 {
		t.Fatal("the running delivery was not released")
	}
}

func TestSecretsAreSealedAndNeverReturned(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h := e.hook(e.rp.ID, "https://registry.example.org/hook")
	var stored string
	if err := e.pool.QueryRow(ctx, "SELECT secret FROM webhooks WHERE id = $1", h.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, testSecret) {
		t.Fatal("the secret is stored in the clear")
	}
	list, err := e.emitter.List(ctx, Scope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.emitter.Get(ctx, Scope{RepositoryID: e.rp.ID}, h.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Replacing without a secret keeps it; with one, changes it.
	upd, err := e.emitter.Update(ctx, Scope{RepositoryID: e.rp.ID}, h.ID, Input{URL: h.URL, Events: []string{ArtifactDeleted}})
	if err != nil {
		t.Fatal(err)
	}
	var after string
	if err := e.pool.QueryRow(ctx, "SELECT secret FROM webhooks WHERE id = $1", h.ID).Scan(&after); err != nil || after != stored {
		t.Fatalf("an update without a secret changed it: %v", err)
	}
	b, err := json.Marshal([]any{h, list, got, upd})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), testSecret) || strings.Contains(string(b), stored) || strings.Contains(string(b), "secret") {
		t.Fatalf("a secret is returned: %s", b)
	}
	// Webhooks of one repository are invisible through another's scope.
	if _, err := e.emitter.Get(ctx, Scope{RepositoryID: e.rp.ID + 1}, h.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get through another repository: %v", err)
	}
	if err := e.emitter.Delete(ctx, Scope{RepositoryID: e.rp.ID + 1}, h.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete through another repository: %v", err)
	}
	// Without a secrets key, webhooks cannot be created.
	noKey, err := secret.NewBox("")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := New(e.pool, noKey, Options{}).Create(ctx, 0, Input{URL: "https://registry.example.org/", Events: []string{"*"},
		Secret: testSecret}, ""); !errors.Is(err, ErrNoSecretsKey) {
		t.Fatalf("create without a secrets key: %v", err)
	}
}

func TestValidate(t *testing.T) {
	s := New(nil, testBox(t), Options{})
	ok := Input{URL: "https://registry.example.org/hook", Events: []string{ArtifactUploaded}, Secret: testSecret}
	for name, mutate := range map[string]func(*Input){
		"no events":       func(in *Input) { in.Events = nil },
		"unknown event":   func(in *Input) { in.Events = []string{"artifact.moved"} },
		"short secret":    func(in *Input) { in.Secret = "short" },
		"decimal host":    func(in *Input) { in.URL = "https://2130706433/" },
		"hex host":        func(in *Input) { in.URL = "https://0x7f.1/" },
		"octal host":      func(in *Input) { in.URL = "https://0177.0.0.1/" },
		"site-local":      func(in *Input) { in.URL = "https://[fec0::1]/" },
		"ipv4-compatible": func(in *Input) { in.URL = "https://[::7f00:1]/" },
		"6to4 relay":      func(in *Input) { in.URL = "https://192.88.99.1/" },
		"public http":     func(in *Input) { in.URL = "http://registry.example.org/hook" },
		"ftp":             func(in *Input) { in.URL = "ftp://registry.example.org/" },
		"credentials":     func(in *Input) { in.URL = "https://user:pw@registry.example.org/" },
		"no host":         func(in *Input) { in.URL = "https:///path" },
		"loopback":        func(in *Input) { in.URL = "http://127.0.0.1:8080/" },
		"metadata":        func(in *Input) { in.URL = "http://169.254.169.254/latest/meta-data/" },
		"ipv6 loopback":   func(in *Input) { in.URL = "http://[::1]/" },
		"mapped loopback": func(in *Input) { in.URL = "http://[::ffff:127.0.0.1]/" },
		"private":         func(in *Input) { in.URL = "http://10.1.2.3/" },
		"unspecified":     func(in *Input) { in.URL = "http://0.0.0.0/" },
	} {
		in := ok
		mutate(&in)
		if _, err := s.validate(context.Background(), &in, true); !errors.Is(err, httpx.ErrBadRequest) {
			t.Errorf("%s: %v, want a bad request", name, err)
		}
	}
	if ev, err := s.validate(context.Background(), &ok, true); err != nil || len(ev) != 1 {
		t.Fatalf("valid input: %v %v", ev, err)
	}
}

// stubLookup makes host names resolve to addrs in ValidateURL for the rest of the test.
func stubLookup(t *testing.T, addrs map[string]string) {
	old := lookup
	t.Cleanup(func() { lookup = old })
	lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		a, ok := addrs[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
}

// TestPlainHTTP: http:// is only for hosts in the allowed networks, unless webhooks.allowInsecureHTTP is set; the
// rule holds when the webhook is saved (after resolving its name) and on the dialled address.
func TestPlainHTTP(t *testing.T) {
	stubLookup(t, map[string]string{"hooks.internal.example.org": "10.20.0.5", "registry.example.org": "8.8.8.8"})
	ctx := context.Background()
	internal := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	g := Guard{Allowed: internal}
	for u, ok := range map[string]bool{
		"http://hooks.internal.example.org/x": true,
		"http://10.20.1.1/x":                  true,
		"http://registry.example.org/x":       false,
		"http://8.8.8.8/x":                    false,
		"https://registry.example.org/x":      true,
		"http://unresolvable.example.org/x":   false,
	} {
		if err := g.ValidateURL(ctx, u); (err == nil) != ok {
			t.Errorf("ValidateURL(%s) = %v, want allowed %v", u, err, ok)
		}
	}
	if err := (Guard{Allowed: internal, AllowInsecureHTTP: true}).ValidateURL(ctx, "http://registry.example.org/x"); err != nil {
		t.Errorf("http with allowInsecureHTTP: %v", err)
	}
	if err := g.checkPlain(netip.MustParseAddr("8.8.8.8")); !errors.Is(err, ErrAddressNotAllowed) {
		t.Errorf("a plain connection to a public address: %v", err)
	}
	if err := g.checkPlain(netip.MustParseAddr("10.20.3.4")); err != nil {
		t.Errorf("a plain connection to an allowed network: %v", err)
	}
	if err := g.Check(netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Errorf("a TLS connection to a public address: %v", err)
	}
}

// TestRepositoryAllowedNetworks: the networks an administrator opens for global webhooks are not open to
// repository webhooks, which have their own list; at save time and at delivery.
func TestRepositoryAllowedNetworks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	rc := newReceiver(t)
	adminOnly := New(e.pool, e.box, Options{AllowedNetworks: loopback})
	if _, _, err := adminOnly.Create(ctx, e.rp.ID, Input{URL: rc.srv.URL, Events: []string{"*"}, Secret: testSecret}, ""); !errors.Is(err, httpx.ErrBadRequest) {
		t.Fatalf("a repository webhook to an admin-only network: %v", err)
	}
	if _, _, err := adminOnly.Create(ctx, 0, Input{URL: rc.srv.URL, Events: []string{"*"}, Secret: testSecret}, ""); err != nil {
		t.Fatalf("a global webhook to an allowed network: %v", err)
	}
	// Saved while the repository list allowed it, then delivered by a node where only global webhooks may reach it.
	repoHook := e.hook(e.rp.ID, rc.srv.URL+"/repo")
	e.opts.RepositoryAllowedNetworks = nil
	e.put("n.txt", "n")
	e.start(e.service("node-a", 1))
	e.waitDone()
	got := rc.delivered()
	if len(got) != 1 || got[0].Payload["repository"] != "files" {
		t.Fatalf("deliveries: %+v, want the global webhook's only", got)
	}
	log, err := e.emitter.Deliveries(ctx, repoHook.ID, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d := log[0]; d.State != "failed" || !strings.Contains(d.LastError, "not allowed") || strings.Contains(d.LastError, "127.0.0.1") {
		t.Fatalf("repository webhook delivery: %+v", d)
	}
}

// TestURLChangeNeedsNewSecret: repointing a webhook keeps no secret: signed deliveries, pending ones included,
// must not go to a URL someone else chose with the old secret.
func TestURLChangeNeedsNewSecret(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h := e.hook(e.rp.ID, "https://registry.example.org/a")
	sc := Scope{RepositoryID: e.rp.ID}
	if _, err := e.emitter.Update(ctx, sc, h.ID, Input{URL: "https://registry.example.org/b", Events: h.Events}); !errors.Is(err, ErrSecretRequired) {
		t.Fatalf("change the url without a secret: %v", err)
	}
	if _, err := e.emitter.Update(ctx, sc, h.ID, Input{URL: h.URL, Events: []string{ArtifactDeleted}}); err != nil {
		t.Fatalf("change the events, keeping the url and secret: %v", err)
	}
	var before string
	if err := e.pool.QueryRow(ctx, "SELECT secret FROM webhooks WHERE id = $1", h.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	upd, err := e.emitter.Update(ctx, sc, h.ID, Input{URL: "https://registry.example.org/b", Events: h.Events, Secret: "a-brand-new-secret-value"})
	if err != nil || upd.URL != "https://registry.example.org/b" {
		t.Fatalf("change the url with a new secret: %v %v", upd, err)
	}
	var after string
	if err := e.pool.QueryRow(ctx, "SELECT secret FROM webhooks WHERE id = $1", h.ID).Scan(&after); err != nil || after == before {
		t.Fatalf("the secret did not change: %v", err)
	}
}

// TestGeneratedSecret: a webhook created without a secret gets a random one, returned only by Create, that signs
// its deliveries.
func TestGeneratedSecret(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var mu sync.Mutex
	var sigOK []bool
	var generated string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		sigOK = append(sigOK, verify(generated, r.Header, body) == nil)
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	h, gen, err := e.emitter.Create(ctx, e.rp.ID, Input{URL: srv.URL, Events: []string{"*"}}, "")
	if err != nil || len(gen) != 64 {
		t.Fatalf("create without a secret: %q %v", gen, err)
	}
	mu.Lock()
	generated = gen
	mu.Unlock()
	if _, gen2, err := e.emitter.Create(ctx, e.rp.ID, Input{URL: srv.URL, Events: []string{"*"}}, ""); err != nil || gen2 == gen {
		t.Fatalf("a second generated secret: %v", err)
	}
	if b, _ := json.Marshal(h); strings.Contains(string(b), gen) {
		t.Fatal("the webhook carries its secret")
	}
	e.put("g.txt", "g")
	e.start(e.service("node-a", 1))
	e.waitDone()
	mu.Lock()
	defer mu.Unlock()
	if len(sigOK) < 1 || !sigOK[0] {
		t.Fatalf("deliveries signed with the generated secret: %v", sigOK)
	}
}

// TestBlockedDownloadsCoalesce: repeated blocked downloads of one artifact queue one delivery per webhook while
// one is pending or within BlockedCoalesce; another artifact, or the same path with other content, queue their
// own. The resource is the artifact's, so blocked downloads are ordered with its uploads.
func TestBlockedDownloadsCoalesce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.hook(e.rp.ID, "https://registry.example.org/hook")
	block := func(path, digest string) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
			return e.emitter.DownloadBlockedTx(ctx, tx, "files", BlockedData{Path: path, Digest: digest, Severity: "high"})
		}); err != nil {
			t.Fatal(err)
		}
	}
	for range 50 {
		block("a.tgz", "sha256:aa")
	}
	if n := e.count("event = 'download.blocked'"); n != 1 {
		t.Fatalf("50 blocked downloads queued %d deliveries, want 1", n)
	}
	block("b.tgz", "sha256:bb")
	block("a.tgz", "sha256:a2")
	if n := e.count("event = 'download.blocked'"); n != 3 {
		t.Fatalf("other artifacts and content: %d deliveries, want 3", n)
	}
	// Delivered, but within the window: still coalesced. After the window: a new one.
	if _, err := e.pool.Exec(ctx, "UPDATE webhook_deliveries SET state = 'succeeded'"); err != nil {
		t.Fatal(err)
	}
	block("a.tgz", "sha256:aa")
	if n := e.count("event = 'download.blocked'"); n != 3 {
		t.Fatalf("a delivered event within the window: %d deliveries, want 3", n)
	}
	if _, err := e.pool.Exec(ctx, "UPDATE webhook_deliveries SET created_at = now() - interval '6 minutes'"); err != nil {
		t.Fatal(err)
	}
	block("a.tgz", "sha256:aa")
	if n := e.count("event = 'download.blocked'"); n != 4 {
		t.Fatalf("after the window: %d deliveries, want 4", n)
	}
	e.put("a.tgz", "x")
	var blocked, uploaded string
	if err := e.pool.QueryRow(ctx, `SELECT (SELECT resource FROM webhook_deliveries WHERE event = 'download.blocked' LIMIT 1),
		(SELECT resource FROM webhook_deliveries WHERE event = 'artifact.uploaded')`).Scan(&blocked, &uploaded); err != nil {
		t.Fatal(err)
	}
	if blocked != uploaded || blocked != fmt.Sprintf("artifact:%d:a.tgz", e.rp.ID) {
		t.Fatalf("resources: blocked %q, uploaded %q", blocked, uploaded)
	}
}

func TestGuard(t *testing.T) {
	g := Guard{}
	for _, a := range []string{"127.0.0.1", "127.1.2.3", "::1", "169.254.169.254", "fd00:ec2::254", "fe80::1", "10.0.0.1",
		"172.16.5.4", "192.168.1.1", "100.64.0.1", "0.0.0.0", "::", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"224.0.0.1", "255.255.255.255", "64:ff9b::a9fe:a9fe", "fec0::1", "::7f00:1", "192.88.99.1"} {
		if err := g.Check(netip.MustParseAddr(a)); !errors.Is(err, ErrAddressNotAllowed) {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if err := g.Check(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	allow := Guard{Allowed: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	if err := allow.Check(netip.MustParseAddr("10.9.8.7")); err != nil {
		t.Errorf("an allowed private network is refused: %v", err)
	}
	if err := allow.Check(netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Error("allowing one network allowed loopback too")
	}
}

// TestSSRFRefusedAfterResolution: a host name that resolves to a blocked address is refused when the delivery
// connects (the check runs on the dialled address), the receiver gets nothing, and the delivery fails at once.
func TestSSRFRefusedAfterResolution(t *testing.T) {
	e := newEnv(t)
	e.opts.AllowedNetworks, e.opts.RepositoryAllowedNetworks = nil, nil
	rc := newReceiver(t)
	_, port, _ := strings.Cut(strings.TrimPrefix(rc.srv.URL, "http://"), ":")
	h := e.hook(e.rp.ID, "http://localhost:"+port+"/hook")
	e.put("ssrf.txt", "x")
	e.start(e.service("node-a", 1))
	e.waitDone()
	if got := rc.snapshot(); len(got) != 0 {
		t.Fatalf("the receiver on loopback got %d requests", len(got))
	}
	log, err := e.emitter.Deliveries(context.Background(), h.ID, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d := log[0]; d.State != "failed" || d.Attempts != 1 || !strings.Contains(d.LastError, "not allowed") ||
		strings.Contains(d.LastError, "127.0.0.1") || strings.Contains(d.LastError, "::1") {
		t.Fatalf("delivery to a loopback name: %+v", d)
	}
}

// TestRedirectsNotFollowed: a 3xx answer is a failed attempt; the redirect target is never called, even when it
// is reachable.
func TestRedirectsNotFollowed(t *testing.T) {
	e := newEnv(t)
	e.opts.MaxAttempts = 1
	rc := newReceiver(t)
	redirect := httptest.NewServer(http.RedirectHandler(rc.srv.URL, http.StatusTemporaryRedirect))
	t.Cleanup(redirect.Close)
	h := e.hook(e.rp.ID, redirect.URL)
	e.put("redir.txt", "x")
	e.start(e.service("node-a", 1))
	e.waitDone()
	if got := rc.snapshot(); len(got) != 0 {
		t.Fatalf("the redirect was followed: %d requests", len(got))
	}
	log, err := e.emitter.Deliveries(context.Background(), h.ID, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d := log[0]; d.State != "failed" || d.ResponseStatus == nil || *d.ResponseStatus != 307 ||
		!strings.Contains(d.LastError, "redirects are not followed") {
		t.Fatalf("redirected delivery: %+v", d)
	}
}

// TestErrorsHideURLs: what is stored, logged and shown of a failed delivery never holds the URL's path, query or
// credentials, which may be tokens.
func TestErrorsHideURLs(t *testing.T) {
	err := fmt.Errorf("deliver: %w", &urlErr{"https://user:pw@registry.example.org/hooks/T000/B000/XXXX?token=abc"})
	got := Redact(err)
	for _, leak := range []string{"user", "pw", "T000", "XXXX", "token", "abc"} {
		if strings.Contains(got, leak) {
			t.Errorf("Redact = %q, leaks %q", got, leak)
		}
	}
	if !strings.Contains(got, "https://registry.example.org") {
		t.Errorf("Redact = %q, want the host kept", got)
	}

	// End to end: a refused connection's error names only the host.
	e := newEnv(t)
	e.opts.MaxAttempts = 1
	h := e.hook(e.rp.ID, "http://127.0.0.1:1/hooks/sekret-path?token=sekret-query")
	e.put("e.txt", "x")
	e.start(e.service("node-a", 1))
	e.waitDone()
	log, lerr := e.emitter.Deliveries(context.Background(), h.ID, 1, 0)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if d := log[0]; d.State != "failed" || d.LastError == "" || strings.Contains(d.LastError, "sekret") {
		t.Fatalf("stored error: %q", d.LastError)
	}
}

type urlErr struct{ u string }

func (u *urlErr) Error() string { return `Post "` + u.u + `": connection refused` }

func TestPrune(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.hook(e.rp.ID, "https://registry.example.org/hook")
	e.put("old.txt", "1")
	e.put("new.txt", "2")
	e.put("pending.txt", "3")
	if _, err := e.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'succeeded', updated_at = now() - interval '40 days'
		WHERE payload->'data'->>'path' = 'old.txt'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'failed' WHERE payload->'data'->>'path' = 'new.txt'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE webhook_deliveries SET updated_at = now() - interval '40 days'
		WHERE payload->'data'->>'path' = 'pending.txt'`); err != nil {
		t.Fatal(err)
	}
	n, err := e.emitter.Prune(ctx, 30*24*time.Hour)
	if err != nil || n != 1 || e.count("true") != 2 {
		t.Fatalf("pruned %d, %v; %d left", n, err, e.count("true"))
	}
}
