// SPDX-License-Identifier: Apache-2.0

//go:build ha && twosite

// Two-site replication tests against the stack in test/ha/twosite (docs/replication.md): site A (two nodes behind
// a load balancer) is the home of the repositories, site B (one node) replicates them, each site with its own
// database, storage and secrets key. They are behind their own build tag, so the single-site HA jobs do not need
// the second stack:
//
//	docker build -t stashyard-twosite:dev .
//	docker compose -p stashyard-twosite -f test/ha/twosite/docker-compose.twosite.yml up -d --wait
//	go test -tags ha,twosite -count=1 -v -run TestTwoSite ./test/ha/...
//
// scripts/ha-twosite.sh runs them all, the mixed-version rolling upgrade (TestTwoSiteRollingUpgrade) included.
package ha

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/replication"
)

// The puller's settings in test/ha/twosite/docker-compose.twosite.yml (STASHYARD_REPLICATION_PEER_TIMEOUT and
// STASHYARD_REPLICATION_PULL_INTERVAL).
const (
	twoSitePeerTimeout  = 5 * time.Second
	twoSitePullInterval = 200 * time.Millisecond
)

var (
	// The sites as the tests reach them: site A through its load balancer and each of its nodes, site B's node.
	siteA  = env("STASHYARD_TWOSITE_A", "http://127.0.0.1:18100")
	siteA1 = env("STASHYARD_TWOSITE_A1", "http://127.0.0.1:18101")
	siteA2 = env("STASHYARD_TWOSITE_A2", "http://127.0.0.1:18102")
	siteB  = env("STASHYARD_TWOSITE_B", "http://127.0.0.1:18111")
	// The sites as they reach each other, on the stack's "wan" network.
	siteAPeerURL = env("STASHYARD_TWOSITE_A_PEER_URL", "http://site-a-lb")
	siteBPeerURL = env("STASHYARD_TWOSITE_B_PEER_URL", "http://site-b-1:8080")

	twoSiteProject = env("STASHYARD_TWOSITE_COMPOSE_PROJECT", "stashyard-twosite")
	// twoSiteFile is the stack's compose file, from this package's directory.
	twoSiteFile = env("STASHYARD_TWOSITE_COMPOSE_FILE", "twosite/docker-compose.twosite.yml")
)

// The peer names: site A knows site B as "site-b" (it replicates from A, and later A from it), site B knows site A
// as "site-a".
const (
	peerB = "site-b"
	peerA = "site-a"
)

// call makes a request with the admin token and fails the test unless it answers want.
func call(t *testing.T, want int, method, url, body string) []byte {
	t.Helper()
	var r *strings.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	var code int
	var b []byte
	if r == nil {
		code, b = do(t, method, url, nil, admin)
	} else {
		code, b = do(t, method, url, r, admin)
	}
	if code != want {
		t.Fatalf("%s %s: %d %s, want %d", method, url, code, b, want)
	}
	return b
}

// waitSites polls cond until it holds, and fails the test with its last description after timeout.
func waitSites(t *testing.T, what string, timeout time.Duration, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ok, last := cond()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s; last: %s", what, timeout, last)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// twoSiteCompose runs docker compose against the two-site stack, with extra environment variables.
func twoSiteCompose(t *testing.T, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-p", twoSiteProject, "-f", twoSiteFile}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// sql runs a statement in a site's database ("site-a-pg" or "site-b-pg") and returns its unaligned output.
func sql(t *testing.T, service, stmt string) string {
	t.Helper()
	return strings.TrimSpace(twoSiteCompose(t, nil, "exec", "-T", service, "psql", "-U", "stashyard", "-d", "stashyard",
		"-v", "ON_ERROR_STOP=1", "-tAc", stmt))
}

var pairOnce sync.Mutex

// pairTwoSites links the sites for replication from A to B, as an administrator would (docs/replication.md): A
// makes a peer entry for B, with a link key, and a replication key for it; B stores A's URL, the key and the link
// key. It does nothing when B already has A.
func pairTwoSites(t *testing.T) {
	t.Helper()
	pairOnce.Lock()
	defer pairOnce.Unlock()
	if code, b := do(t, "GET", siteB+"/api/v1/replication/peers/"+peerA, nil, admin); code == 200 {
		var p struct {
			URL        string
			HasKey     bool
			HasLinkKey bool
		}
		if err := json.Unmarshal(b, &p); err == nil && p.URL != "" && p.HasKey && p.HasLinkKey {
			return
		}
	}
	var p struct{ LinkKey string }
	if err := json.Unmarshal(call(t, 201, "POST", siteA+"/api/v1/replication/peers", fmt.Sprintf(`{"name":%q}`, peerB)), &p); err != nil || p.LinkKey == "" {
		t.Fatalf("site A made no link key for site B: %v %+v", err, p)
	}
	secret := replicationKey(t, siteA, peerB)
	in, _ := json.Marshal(map[string]string{"url": siteAPeerURL, "key": secret, "linkKey": p.LinkKey})
	call(t, 201, "PUT", siteB+"/api/v1/replication/peers/"+peerA, string(in))
}

// pairBackTwoSites lets site A pull from site B too, for demoting A once B is promoted: B makes a replication key
// for A's entry and A stores B's URL and the key (the link key is the pair's, shared already).
func pairBackTwoSites(t *testing.T) {
	t.Helper()
	secret := replicationKey(t, siteB, peerA)
	in, _ := json.Marshal(map[string]string{"url": siteBPeerURL, "key": secret})
	call(t, 200, "PUT", siteA+"/api/v1/replication/peers/"+peerB, string(in))
}

// replicationKey makes a replication key for a peer entry and returns its secret.
func replicationKey(t *testing.T, site, peer string) string {
	t.Helper()
	var k struct{ Secret string }
	if err := json.Unmarshal(call(t, 201, "POST", site+"/api/v1/replication/peers/"+peer+"/keys", fmt.Sprintf(`{"name":%q}`, unique("key"))), &k); err != nil || k.Secret == "" {
		t.Fatalf("no replication key for %s at %s: %v", peer, site, err)
	}
	return k.Secret
}

// homeAndReplica creates repo at site A as a home replicated to B, and its replica at B, and waits until the
// replica follows the feed.
func homeAndReplica(t *testing.T, repo string) {
	t.Helper()
	call(t, 201, "POST", siteA+"/api/v1/repositories", fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"local":{"allowOverwrite":true,"replication":{"enabled":true,"peers":[%q]}}}`, repo, peerB))
	pairTwoSites(t)
	call(t, 201, "POST", siteB+"/api/v1/repositories", fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"local":{"replica":{"peer":%q}}}`, repo, peerA))
}

type twoSiteReplica struct {
	State          string
	Cursor         int64
	LastError      string
	HomeEpoch      int64
	HomeFencedSeq  *int64
	Promotable     bool
	OpenDivergence int64
}

func replicaStatus(t *testing.T, site, repo string) twoSiteReplica {
	t.Helper()
	var st twoSiteReplica
	if err := json.Unmarshal(call(t, 200, "GET", site+"/api/v1/replication/replicas/"+repo, ""), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func waitReplicaState(t *testing.T, site, repo, what string, timeout time.Duration, cond func(twoSiteReplica) bool) twoSiteReplica {
	t.Helper()
	var st twoSiteReplica
	waitSites(t, what, timeout, func() (bool, string) {
		st = replicaStatus(t, site, repo)
		return cond(st), fmt.Sprintf("%+v", st)
	})
	return st
}

// put writes a file and fails the test unless it is created.
func put(t *testing.T, site, repo, path, body string) {
	t.Helper()
	call(t, 201, "PUT", fmt.Sprintf("%s/generic/%s/%s", site, repo, path), body)
}

// waitFiles waits until every path in want reads back at site with its content, and every path in gone is absent.
func waitFiles(t *testing.T, site, repo string, want map[string]string, gone []string, timeout time.Duration) {
	t.Helper()
	waitSites(t, fmt.Sprintf("%d files and %d deletions of %s at %s", len(want), len(gone), repo, site), timeout, func() (bool, string) {
		for path, body := range want {
			code, b := do(t, "GET", fmt.Sprintf("%s/generic/%s/%s", site, repo, path), nil, admin)
			if code != 200 || string(b) != body {
				return false, fmt.Sprintf("%s: %d %q, want %q", path, code, b, body)
			}
		}
		for _, path := range gone {
			if code, _ := do(t, "GET", fmt.Sprintf("%s/generic/%s/%s", site, repo, path), nil, admin); code != 404 {
				return false, fmt.Sprintf("%s: %d, want 404 (deleted at the home)", path, code)
			}
		}
		return true, ""
	})
}

// settle waits a few pull intervals, so the replica has acknowledged (with its next request) what it applied.
func settle() { time.Sleep(2 * time.Second) }

// TestTwoSiteBackfillLive: a repository with history at site A is backfilled at site B, then follows changes
// written through either of A's nodes (new files, overwrites, deletes); B refuses writes to its replica.
func TestTwoSiteBackfillLive(t *testing.T) {
	repo := unique("bf")
	call(t, 201, "POST", siteA+"/api/v1/repositories", fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"local":{"allowOverwrite":true,"replication":{"enabled":true,"peers":[%q]}}}`, repo, peerB))
	want := map[string]string{}
	for i := range 20 {
		path := fmt.Sprintf("old/%02d.txt", i)
		want[path] = fmt.Sprintf("v1 %s %s", repo, path)
		put(t, []string{siteA1, siteA2}[i%2], repo, path, want[path])
	}
	call(t, 204, "DELETE", fmt.Sprintf("%s/generic/%s/old/00.txt", siteA, repo), "")
	delete(want, "old/00.txt")

	pairTwoSites(t)
	call(t, 201, "POST", siteB+"/api/v1/repositories", fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"local":{"replica":{"peer":%q}}}`, repo, peerA))
	waitFiles(t, siteB, repo, want, []string{"old/00.txt"}, 2*time.Minute)
	waitReplicaState(t, siteB, repo, "the replica goes live", time.Minute, func(s twoSiteReplica) bool { return s.State == "live" })

	// Live: new files and overwrites through both nodes, deletes.
	for i := range 10 {
		path := fmt.Sprintf("new/%02d.txt", i)
		want[path] = fmt.Sprintf("live %s %s", repo, path)
		put(t, []string{siteA1, siteA2}[i%2], repo, path, want[path])
	}
	want["old/05.txt"] = "v2 overwritten"
	put(t, siteA2, repo, "old/05.txt", want["old/05.txt"])
	gone := []string{"old/00.txt", "old/01.txt", "new/03.txt"}
	for _, path := range gone[1:] {
		call(t, 204, "DELETE", fmt.Sprintf("%s/generic/%s/%s", siteA1, repo, path), "")
		delete(want, path)
	}
	waitFiles(t, siteB, repo, want, gone, time.Minute)
	if st := replicaStatus(t, siteB, repo); st.State != "live" || st.LastError != "" {
		t.Errorf("replica after the live changes: %+v", st)
	}

	// The replica is read-only.
	if code, b := do(t, "PUT", fmt.Sprintf("%s/generic/%s/local.txt", siteB, repo), strings.NewReader("x"), admin); code == 201 {
		t.Errorf("a write to the replica was accepted: %s", b)
	}
}

// TestTwoSiteReplicationLag (docs/ha.md, "Recovery targets"): uploads at site A appear at site B within the
// replication lag bound, 4 x peerTimeout + pullInterval (the time within which a cut link shows, docs/replication.md),
// as a p99 over 100 uploads made through both of A's nodes. Each upload's lag is the time from its acknowledgement
// at A to the first listing at B that shows it, polled every 50 ms.
func TestTwoSiteReplicationLag(t *testing.T) {
	const uploads = 100
	bound := 4*twoSitePeerTimeout + twoSitePullInterval
	repo := unique("lag")
	call(t, 201, "POST", siteA+"/api/v1/repositories", fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"local":{"replication":{"enabled":true,"peers":[%q]}}}`, repo, peerB))
	pairTwoSites(t)
	call(t, 201, "POST", siteB+"/api/v1/repositories", fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"local":{"replica":{"peer":%q}}}`, repo, peerA))
	waitReplicaState(t, siteB, repo, "the replica goes live", time.Minute, func(s twoSiteReplica) bool { return s.State == "live" })

	var (
		mu      sync.Mutex
		acked   = map[string]time.Time{} // file name -> when site A acknowledged its upload
		seen    = map[string]time.Time{} // file name -> when site B first listed it
		lastAck time.Time
		done    atomic.Bool
	)
	// The poller lists the folder at site B until it has seen every upload, or twice the bound has passed since
	// the last one.
	truncated := false // guarded by mu
	poller := make(chan struct{})
	go func() {
		defer close(poller)
		for {
			finished := done.Load()
			// Not do(): it fails the test with t.Fatal, which only the test's own goroutine may call. A failed
			// listing is retried.
			code, b := 0, []byte(nil)
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/v1/repositories/%s/tree?path=lag/", siteB, repo), nil)
			req.Header.Set("Authorization", "Bearer "+token)
			if res, err := http.DefaultClient.Do(req); err == nil {
				code = res.StatusCode
				b, _ = io.ReadAll(res.Body)
				_ = res.Body.Close()
			}
			at := time.Now()
			mu.Lock()
			if code == 200 {
				// The listing has no pages: it holds up to 1,000 entries (api maxTreeEntries) and says when it
				// stopped there, which would leave files unseen.
				var tree struct {
					Entries   []struct{ Name string }
					Truncated bool
				}
				if err := json.Unmarshal(b, &tree); err == nil {
					truncated = truncated || tree.Truncated
					for _, e := range tree.Entries {
						if _, ok := seen[e.Name]; !ok {
							seen[e.Name] = at
						}
					}
				}
			}
			stop := finished && (len(seen) >= uploads || at.Sub(lastAck) > 2*bound)
			mu.Unlock()
			if stop {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	for i := range uploads {
		name := fmt.Sprintf("%03d.txt", i)
		put(t, []string{siteA1, siteA2}[i%2], repo, "lag/"+name, fmt.Sprint("lag ", i))
		mu.Lock()
		acked[name] = time.Now()
		lastAck = acked[name]
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
	done.Store(true)
	<-poller
	if truncated {
		t.Errorf("site B's listing of lag/ stopped at its limit: %d uploads is more than one listing holds", uploads)
	}

	var lags []time.Duration
	var missing []string
	for name, at := range acked {
		if s, ok := seen[name]; ok {
			lags = append(lags, max(0, s.Sub(at)))
		} else {
			missing = append(missing, name)
		}
	}
	p99 := percentile(lags, 99)
	report(t, "%d uploads: lag to the other site p50 %v, p99 %v, max %v (target p99 within %v, 4 x peerTimeout + "+
		"pullInterval); %d never arrived", uploads, percentile(lags, 50).Round(time.Millisecond),
		p99.Round(time.Millisecond), percentile(lags, 100).Round(time.Millisecond), bound, len(missing))
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d uploads never reached site B within %v of the last: %v", len(missing), 2*bound, missing)
	}
	if p99 > bound {
		t.Errorf("p99 replication lag %v, want within %v", p99.Round(time.Millisecond), bound)
	}
}

// TestTwoSitePromotion: site A (the home) dies with a write site B never received; B is promoted with force and
// takes writes. A returns, unfenced, and takes another write. A is then demoted to a replica of B: both writes B
// never acknowledged are listed as divergence (path and digest) and kept as they are at A, while B's write reaches A.
func TestTwoSitePromotion(t *testing.T) {
	repo := unique("promote")
	homeAndReplica(t, repo)
	put(t, siteA, repo, "seed.txt", "seed")
	waitFiles(t, siteB, repo, map[string]string{"seed.txt": "seed"}, nil, time.Minute)
	waitReplicaState(t, siteB, repo, "live", time.Minute, func(s twoSiteReplica) bool { return s.State == "live" })
	settle()

	// A write B never receives (its replica is paused, as if the link were down), then site A dies.
	call(t, 200, "POST", siteB+"/api/v1/replication/replicas/"+repo+"/pause", "")
	unrep := map[string]string{"unrep1.txt": "written at A before it died " + repo}
	put(t, siteA, repo, "unrep1.txt", unrep["unrep1.txt"])
	twoSiteCompose(t, nil, "kill", "site-a-1", "site-a-2")
	restarted := false
	defer func() {
		if !restarted {
			twoSiteCompose(t, nil, "start", "site-a-1", "site-a-2")
		}
	}()

	// Without force the promotion is refused: the home was not fenced.
	if code, b := do(t, "POST", siteB+"/api/v1/replication/replicas/"+repo+"/promote", strings.NewReader(`{}`), admin); code != 409 {
		t.Errorf("promotion without force while the home is unfenced: %d %s", code, b)
	}
	var promoted struct {
		OldHome  string
		Epoch    int64
		Forced   bool
		Warnings []string
	}
	if err := json.Unmarshal(call(t, 200, "POST", siteB+"/api/v1/replication/replicas/"+repo+"/promote", `{"force":true}`), &promoted); err != nil {
		t.Fatal(err)
	}
	if !promoted.Forced || promoted.Epoch < 2 || promoted.OldHome != peerA || len(promoted.Warnings) == 0 {
		t.Errorf("forced promotion = %+v", promoted)
	}
	put(t, siteB, repo, "b-only.txt", "written at B after the promotion")
	put(t, siteB, repo, "seed.txt", "seed, overwritten at B")
	if code, _ := do(t, "GET", fmt.Sprintf("%s/generic/%s/unrep1.txt", siteB, repo), nil, admin); code != 404 {
		t.Errorf("B has the write it never received: %d", code)
	}

	// Site A comes back, still a home and unfenced (split brain), and takes another write.
	twoSiteCompose(t, nil, "start", "site-a-1", "site-a-2")
	restarted = true
	waitReady(t, siteA1)
	waitReady(t, siteA2)
	waitSites(t, "site A's load balancer", time.Minute, func() (bool, string) {
		code, _ := do(t, "GET", siteA+"/readyz", nil, nil)
		return code == 200, strconv.Itoa(code)
	})
	unrep["unrep2.txt"] = "written at A after it came back " + repo
	put(t, siteA, repo, "unrep2.txt", unrep["unrep2.txt"])

	// A is demoted to a replica of B.
	pairBackTwoSites(t)
	var demoted struct {
		NewHome      string
		Unreplicated int64
	}
	if err := json.Unmarshal(call(t, 200, "POST", siteA+"/api/v1/replication/homes/"+repo+"/demote", fmt.Sprintf(`{"peer":%q}`, peerB)), &demoted); err != nil {
		t.Fatal(err)
	}
	if demoted.Unreplicated != int64(len(unrep)) {
		t.Errorf("demotion listed %d unreplicated writes, want %d (%v): %+v", demoted.Unreplicated, len(unrep), unrep, demoted)
	}
	var list struct{ Entries []divergenceItem }
	if err := json.Unmarshal(call(t, 200, "GET", siteA+"/api/v1/replication/divergence?repository="+repo, ""), &list); err != nil {
		t.Fatal(err)
	}
	listed := map[string]divergenceItem{}
	for _, e := range list.Entries {
		listed[e.Path] = e
	}
	for path, body := range unrep {
		e, ok := listed[path]
		sum := sha256.Sum256([]byte(body))
		switch {
		case !ok:
			t.Errorf("%s is not listed as divergence: %+v", path, list.Entries)
		case e.Reason != "unreplicated" || !strings.HasSuffix(e.LocalDigest, hex.EncodeToString(sum[:])):
			t.Errorf("divergence of %s = %+v, want reason unreplicated and the digest of %q", path, e, body)
		}
	}
	if len(list.Entries) != len(unrep) {
		t.Errorf("divergence lists %d entries, want %d: %+v", len(list.Entries), len(unrep), list.Entries)
	}

	// A follows B (B's writes arrive), and keeps what it listed as it is.
	waitFiles(t, siteA, repo, map[string]string{"b-only.txt": "written at B after the promotion", "seed.txt": "seed, overwritten at B"}, nil, 2*time.Minute)
	waitReplicaState(t, siteA, repo, "A follows B with the divergence open", time.Minute, func(s twoSiteReplica) bool {
		return s.State == "live" && s.OpenDivergence == int64(len(unrep))
	})
	waitFiles(t, siteA, repo, unrep, nil, 5*time.Second)
	if code, b := do(t, "PUT", fmt.Sprintf("%s/generic/%s/after.txt", siteA, repo), strings.NewReader("x"), admin); code == 201 {
		t.Errorf("A took a write after its demotion: %s", b)
	}
}

type divergenceItem struct {
	ID          int64
	Path        string
	Reason      string
	HomeDigest  string
	LocalDigest string
}

// disconnectWAN cuts a service of the two-site stack off the "wan" network only (the sites' link), keeping it on
// its own site's network, and returns a function that connects it again.
func disconnectWAN(t *testing.T, service string) func() {
	t.Helper()
	id := strings.TrimSpace(twoSiteCompose(t, nil, "ps", "-q", service))
	network := twoSiteProject + "_wan"
	if out, err := exec.Command("docker", "network", "disconnect", network, id).CombinedOutput(); err != nil {
		t.Fatalf("disconnect %s from %s: %v\n%s", service, network, err, out)
	}
	connected := false
	return func() {
		if connected {
			return
		}
		connected = true
		if out, err := exec.Command("docker", "network", "connect", "--alias", service, network, id).CombinedOutput(); err != nil {
			t.Errorf("connect %s to %s: %v\n%s", service, network, err, out)
		}
	}
}

// TestTwoSitePartition: with the link between the sites cut, site B shows the error and stalls while A keeps
// taking writes; once the link is back, B catches up.
func TestTwoSitePartition(t *testing.T) {
	repo := unique("part")
	homeAndReplica(t, repo)
	put(t, siteA, repo, "before.txt", "before")
	waitFiles(t, siteB, repo, map[string]string{"before.txt": "before"}, nil, time.Minute)
	waitReplicaState(t, siteB, repo, "live", time.Minute, func(s twoSiteReplica) bool { return s.State == "live" })

	reconnect := disconnectWAN(t, "site-a-lb")
	defer reconnect()
	want := map[string]string{"before.txt": "before"}
	for i := range 5 {
		path := fmt.Sprintf("during/%d.txt", i)
		want[path] = "written during the partition " + path
		put(t, []string{siteA1, siteA2}[i%2], repo, path, want[path])
	}
	call(t, 204, "DELETE", fmt.Sprintf("%s/generic/%s/before.txt", siteA1, repo), "")
	delete(want, "before.txt")

	// A cut link drops packets rather than refusing them: a pull fails only when it times out, so the error shows
	// within the documented bound (docs/replication.md) for the stack's settings, and the stall after
	// STASHYARD_REPLICATION_STALL_AFTER=2 failures in a row, plus the backoff.
	bound := replication.PartitionDetectionBound(twoSitePeerTimeout, twoSitePullInterval)
	st := waitReplicaState(t, siteB, repo, "B shows the error", bound+15*time.Second, func(s twoSiteReplica) bool {
		return s.LastError != ""
	})
	t.Logf("replica after the first failed pull: %+v", st)
	st = waitReplicaState(t, siteB, repo, "B stalls", 3*time.Minute, func(s twoSiteReplica) bool {
		return s.State == "stalled" && s.LastError != ""
	})
	t.Logf("replica during the partition: %+v", st)
	for path := range want {
		if code, _ := do(t, "GET", fmt.Sprintf("%s/generic/%s/%s", siteB, repo, path), nil, admin); code != 404 {
			t.Errorf("%s reached B across the partition: %d", path, code)
		}
	}
	if code, _ := do(t, "GET", siteB+"/generic/"+repo+"/before.txt", nil, admin); code != 200 {
		t.Errorf("B lost before.txt while partitioned: %d", code)
	}

	reconnect()
	waitFiles(t, siteB, repo, want, []string{"before.txt"}, 2*time.Minute)
	waitReplicaState(t, siteB, repo, "B is live again without an error", time.Minute, func(s twoSiteReplica) bool {
		return s.State == "live" && s.LastError == ""
	})
}

// TestTwoSiteRetentionOverrun: site B falls further behind than site A's feed retention (its replica is paused, and
// the rows it did not read are made older than the retention and pruned); B's next pull is refused with
// cursor_expired, and B resyncs from a snapshot on its own and converges, deletions included.
func TestTwoSiteRetentionOverrun(t *testing.T) {
	const resyncs = `stashyard_replication_resyncs_total{reason="cursor_expired"}`
	repo := unique("retain")
	homeAndReplica(t, repo)
	want := map[string]string{"keep.txt": "keep", "gone.txt": "gone"}
	for path, body := range want {
		put(t, siteA, repo, path, body)
	}
	waitFiles(t, siteB, repo, want, nil, time.Minute)
	waitReplicaState(t, siteB, repo, "live", time.Minute, func(s twoSiteReplica) bool { return s.State == "live" })
	settle()
	before := metric(t, siteB, resyncs)

	call(t, 200, "POST", siteB+"/api/v1/replication/replicas/"+repo+"/pause", "")
	for i := range 5 {
		path := fmt.Sprintf("behind/%d.txt", i)
		want[path] = "written while B was behind " + path
		put(t, siteA, repo, path, want[path])
	}
	want["keep.txt"] = "keep, overwritten"
	put(t, siteA, repo, "keep.txt", want["keep.txt"])
	call(t, 204, "DELETE", fmt.Sprintf("%s/generic/%s/gone.txt", siteA, repo), "")
	delete(want, "gone.txt")

	// The retention is at least an hour: age the rows instead, and run the prune now rather than in five minutes.
	uid := fmt.Sprintf(`(SELECT uid from repositories WHERE name = '%s')`, repo)
	sql(t, "site-a-pg", `UPDATE replication_feed SET created_at = now() - interval '8 days' WHERE repository_uid = `+uid)
	sql(t, "site-a-pg", `UPDATE schedules SET next_run_at = now() WHERE name = 'replication-prune'`)
	waitSites(t, "the prune raises B's floor past its cursor", 90*time.Second, func() (bool, string) {
		out := sql(t, "site-a-pg", `SELECT count(*) from replication_peer_cursors WHERE floor_seq > acked_seq AND repository_uid = `+uid)
		return out == "1", out
	})

	call(t, 200, "POST", siteB+"/api/v1/replication/replicas/"+repo+"/resume", "")
	waitFiles(t, siteB, repo, want, []string{"gone.txt"}, 2*time.Minute)
	waitReplicaState(t, siteB, repo, "B is live after the resync", time.Minute, func(s twoSiteReplica) bool {
		return s.State == "live" && s.LastError == ""
	})
	if after := metric(t, siteB, resyncs); after <= before {
		t.Errorf("%s = %v, was %v: no resync counted", resyncs, after, before)
	}
	var audit struct {
		Entries []struct {
			Action, Target string
			Details        map[string]any
		}
	}
	if err := json.Unmarshal(call(t, 200, "GET", siteB+"/api/v1/audit?action=replication.resync&target="+repo, ""), &audit); err != nil {
		t.Fatal(err)
	}
	if len(audit.Entries) == 0 || audit.Entries[0].Details["reason"] != "cursor_expired" {
		t.Errorf("no replication.resync audit entry with reason cursor_expired for %s: %+v", repo, audit.Entries)
	}
}

// TestTwoSiteRollingUpgrade: site A starts on an earlier release (STASHYARD_TWOSITE_PREV_IMAGE, which replicates but
// has no fence), and its nodes are replaced with the current one one at a time while site B replicates from it and
// writes keep coming. Replication keeps working throughout; fencing is refused, naming the old node, while one
// serves, and works once every node is upgraded. scripts/ha-twosite.sh starts the stack with site A on the earlier
// release for it.
func TestTwoSiteRollingUpgrade(t *testing.T) {
	prev := os.Getenv("STASHYARD_TWOSITE_PREV_IMAGE")
	if prev == "" {
		t.Skip("set STASHYARD_TWOSITE_PREV_IMAGE (and start site A on it) to run the mixed-version upgrade; scripts/ha-twosite.sh does")
	}
	cur := env("STASHYARD_TWOSITE_IMAGE", "stashyard-twosite:dev")
	repo := unique("upgrade")
	// Site A is on the earlier release: it has no fence.
	if code, b := do(t, "POST", siteA1+"/api/v1/replication/homes/"+repo+"/fence", nil, admin); code != 404 && code != 405 {
		t.Fatalf("site A does not run the earlier release (STASHYARD_TWOSITE_IMAGE_A1=%s): the fence answered %d %s", prev, code, b)
	}
	homeAndReplica(t, repo)

	// Writes keep coming through site A's load balancer while its nodes are replaced; every one that succeeded
	// must reach B.
	var (
		mu      sync.Mutex
		written = map[string]string{}
		failed  atomic.Int64
		stop    = make(chan struct{})
		done    = make(chan struct{})
	)
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
			path, body := fmt.Sprintf("w/%04d.txt", i), fmt.Sprintf("write %d of %s", i, repo)
			code, _ := do(t, "PUT", fmt.Sprintf("%s/generic/%s/%s", siteA, repo, path), strings.NewReader(body), admin)
			if code != 201 {
				failed.Add(1)
				continue
			}
			mu.Lock()
			written[path] = body
			mu.Unlock()
		}
	}()
	stopWriter := sync.OnceFunc(func() { close(stop); <-done })
	defer stopWriter()
	snapshot := func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		m := make(map[string]string, len(written))
		for k, v := range written {
			m[k] = v
		}
		return m
	}

	images := []string{"STASHYARD_TWOSITE_IMAGE_A1=" + prev, "STASHYARD_TWOSITE_IMAGE_A2=" + prev, "STASHYARD_TWOSITE_IMAGE_B1=" + cur}
	replace := func(i int, service, url string) {
		t.Helper()
		images[i] = fmt.Sprintf("STASHYARD_TWOSITE_IMAGE_A%d=%s", i+1, cur)
		twoSiteCompose(t, images, "up", "-d", "--no-deps", "--no-build", "--wait", service)
		waitReady(t, url)
		time.Sleep(11 * time.Second) // nginx re-resolves the replaced node's name and retries it
		path := "after-" + service + ".txt"
		put(t, url, repo, path, "written through "+service)
		waitFiles(t, siteB, repo, map[string]string{path: "written through " + service}, nil, time.Minute)
		waitFiles(t, siteB, repo, snapshot(), nil, time.Minute)
	}

	waitFiles(t, siteB, repo, snapshot(), nil, time.Minute)
	replace(0, "site-a-1", siteA1)

	// Mixed versions: fencing is refused while the old node serves, and the refusal names it.
	code, b := do(t, "POST", siteA1+"/api/v1/replication/homes/"+repo+"/fence", nil, admin)
	if code != 409 || !strings.Contains(string(b), "site-a-2") {
		t.Errorf("fence with site-a-2 on the earlier release = %d %s, want 409 naming site-a-2", code, b)
	}
	if st := replicaStatus(t, siteB, repo); st.HomeFencedSeq != nil {
		t.Errorf("B sees a fence after a refused one: %+v", st)
	}

	replace(1, "site-a-2", siteA2)
	stopWriter()
	final := snapshot()
	waitFiles(t, siteB, repo, final, nil, 2*time.Minute)
	t.Logf("%d writes during the upgrade reached site B; %d failed at site A", len(final), failed.Load())
	if len(final) == 0 {
		t.Fatal("no write succeeded during the upgrade")
	}
	if st := replicaStatus(t, siteB, repo); st.State != "live" || st.LastError != "" {
		t.Errorf("replica after the upgrade: %+v", st)
	}

	// Every node is upgraded (the old node's row says so once it is replaced): the fence is taken, and B applies
	// up to it.
	var fenced struct {
		Epoch    int64
		FencedAt *time.Time
	}
	waitSites(t, "the fence is accepted once every node is upgraded", 30*time.Second, func() (bool, string) {
		code, b := do(t, "POST", siteA+"/api/v1/replication/homes/"+repo+"/fence", nil, admin)
		if code != 200 {
			return false, fmt.Sprintf("%d %s", code, b)
		}
		return json.Unmarshal(b, &fenced) == nil && fenced.FencedAt != nil, string(b)
	})
	waitReplicaState(t, siteB, repo, "B applies up to the fence", time.Minute, func(s twoSiteReplica) bool {
		return s.HomeFencedSeq != nil && s.Promotable && s.HomeEpoch == fenced.Epoch
	})
	if code, _ := do(t, "PUT", fmt.Sprintf("%s/generic/%s/fenced.txt", siteA, repo), bytes.NewReader([]byte("x")), admin); code == 201 {
		t.Error("the fenced home took a write")
	}
	call(t, 200, "POST", siteA+"/api/v1/replication/homes/"+repo+"/unfence", `{"force":true}`)
	put(t, siteA, repo, "unfenced.txt", "after the unfence")
	waitFiles(t, siteB, repo, map[string]string{"unfenced.txt": "after the unfence"}, nil, time.Minute)
}
