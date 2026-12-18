// SPDX-License-Identifier: Apache-2.0

//go:build ha

package ha

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// composeFile is the stack's compose file, from this package's directory.
const composeFile = "../../deploy/compose/docker-compose.yml"

// composeUp recreates services with STASHYARD_IMAGE set to image, without touching their dependencies.
func composeUp(t *testing.T, image string, services ...string) {
	t.Helper()
	args := append([]string{"compose", "-p", project, "-f", composeFile, "up", "-d", "--no-deps", "--no-build", "--wait"}, services...)
	cmd := exec.Command("docker", args...)
	cmd.Env = append(os.Environ(), "STASHYARD_IMAGE="+image)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
}

// composeWait waits until a service's container has stopped.
func composeWait(t *testing.T, service string) {
	t.Helper()
	cmd := exec.Command("docker", "compose", "-p", project, "wait", service)
	// docker compose wait exits with the container's exit status: 137 after a kill.
	if out, err := cmd.CombinedOutput(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("docker compose wait %s: %v\n%s", service, err, out)
		}
	}
}

// lbSettled waits until the load balancer uses a replaced node again before the next one is replaced: nginx
// re-resolves node names every 5 seconds and retries a node it marked failed after 5 seconds, so it waits 11
// seconds, then needs 20 good answers in a row through the load balancer.
func lbSettled(t *testing.T) {
	t.Helper()
	time.Sleep(11 * time.Second)
	deadline := time.Now().Add(60 * time.Second)
	for ok := 0; ok < 20; {
		res, err := http.Get(lb + "/readyz")
		if err == nil {
			_ = res.Body.Close()
		}
		if err == nil && res.StatusCode == http.StatusOK {
			ok++
		} else {
			ok = 0
		}
		if time.Now().After(deadline) {
			t.Fatal("the load balancer did not settle within 60s of a node's replacement")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// restartNode1 starts node 1 again at the end of a test that stopped it.
func restartNode1(t *testing.T) {
	t.Helper()
	compose(t, "start", "stashyard-1")
	waitReady(t, node1)
}

// TestNodeKilledMidDownload: a client whose download breaks off because its node was killed resumes it with a
// range request through the load balancer and gets the whole file. A node killed while it fetches a remote file
// leaves no lock behind: the other node serves the file.
func TestNodeKilledMidDownload(t *testing.T) {
	t.Run("local blob, resumed with a range request", func(t *testing.T) {
		repo := unique("dl")
		createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))
		payload := make([]byte, 64<<20)
		_, _ = rand.Read(payload)
		path := fmt.Sprintf("/generic/%s/big.bin", repo)
		if code, b := do(t, "PUT", lb+path, bytes.NewReader(payload), admin); code != 201 {
			t.Fatalf("upload: %d %s", code, b)
		}

		res, err := http.Get(node1 + path)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4<<20)
		if _, err := io.ReadFull(res.Body, got); err != nil {
			t.Fatalf("first part: %v", err)
		}
		compose(t, "kill", "stashyard-1")
		defer restartNode1(t)
		// What the client still reads until the connection drops; the kernel buffers may hold some more.
		rest, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err == nil && len(got)+len(rest) == len(payload) {
			t.Skip("the whole body was buffered before the node died")
		}
		got = append(got, rest...)

		req, _ := http.NewRequest(http.MethodGet, lb+path, nil)
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", len(got)))
		res, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusPartialContent {
			t.Fatalf("range request through the load balancer: %d", res.StatusCode)
		}
		tail, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if sha256.Sum256(append(got, tail...)) != sha256.Sum256(payload) {
			t.Errorf("the resumed download differs: %d + %d bytes", len(got), len(tail))
		}
	})

	t.Run("remote file, node killed while fetching it", func(t *testing.T) {
		payload := bytes.Repeat([]byte("r"), 1<<20)
		file := unique("slow") + ".bin"
		if code, b := do(t, "PUT", upstream+"/_seed/"+file+"?delay=4s", bytes.NewReader(payload), nil); code != 204 {
			t.Fatalf("seed upstream: %d %s", code, b)
		}
		repo := unique("dlr")
		createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`, repo, upstreamInternal+"/files"))
		path := fmt.Sprintf("/generic/%s/%s", repo, file)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, node1+path, nil)
			if res, err := http.DefaultClient.Do(req); err == nil {
				_ = res.Body.Close()
			}
		}()
		// Node 1 holds the download's lock while the upstream waits; then it dies.
		waitUpstreamHit(t, file)
		compose(t, "kill", "stashyard-1")
		defer restartNode1(t)

		start := time.Now()
		code, b := do(t, "GET", node2+path, nil, nil)
		if code != 200 || !bytes.Equal(b, payload) {
			t.Fatalf("node 2 after node 1 died mid-fetch: %d, %d bytes", code, len(b))
		}
		// The upstream's delay plus some slack; a lock left behind would hold node 2 far longer.
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("node 2 waited %v for the dead node's download", d)
		}
	})

	// A crashed host or a partition closes nothing: the database learns that node 1 is gone only from its
	// keepalives on node 1's connections (internal/db), which then end node 1's session and release its lock.
	// Without them node 2 would wait for the kernel default, two hours.
	t.Run("remote file, node cut off from the network while fetching it", func(t *testing.T) {
		payload := bytes.Repeat([]byte("p"), 1<<20)
		file := unique("part") + ".bin"
		if code, b := do(t, "PUT", upstream+"/_seed/"+file+"?delay=4s", bytes.NewReader(payload), nil); code != 204 {
			t.Fatalf("seed upstream: %d %s", code, b)
		}
		repo := unique("dlp")
		createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`, repo, upstreamInternal+"/files"))
		path := fmt.Sprintf("/generic/%s/%s", repo, file)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, node1+path, nil)
			if res, err := http.DefaultClient.Do(req); err == nil {
				_ = res.Body.Close()
			}
		}()
		waitUpstreamHit(t, file)
		reconnect := disconnect(t, "stashyard-1")
		defer func() {
			reconnect()
			// Node 1's connections died with the partition; a restart gives it a clean start for the next tests.
			compose(t, "restart", "stashyard-1")
			waitReady(t, node1)
		}()

		start := time.Now()
		client := &http.Client{Timeout: 90 * time.Second}
		res, err := client.Get(node2 + path)
		if err != nil {
			t.Fatalf("node 2 after node 1 was cut off mid-fetch (waited %v): %v", time.Since(start), err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK || !bytes.Equal(b, payload) {
			t.Fatalf("node 2 after node 1 was cut off mid-fetch: %d, %d bytes", res.StatusCode, len(b))
		}
		// About 25 seconds of keepalives, then the upstream's delay.
		if d := time.Since(start); d > 60*time.Second {
			t.Errorf("node 2 waited %v for the cut-off node's lock", d)
		}
		t.Logf("node 2 served the file %v after node 1 was cut off", time.Since(start).Round(time.Second))
	})
}

// waitUpstreamHit waits until the fake upstream has been asked for file once: the node asking holds its lock.
func waitUpstreamHit(t *testing.T, file string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, b := do(t, "GET", upstream+"/_hits/"+file, nil, nil); string(b) == "1" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the upstream was not asked for %s within 3s", file)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// disconnect cuts a service's container off from its networks, as a partition or a crashed host would, and
// returns a function that connects it again.
func disconnect(t *testing.T, service string) func() {
	t.Helper()
	out, err := exec.Command("docker", "compose", "-p", project, "ps", "-q", service).Output()
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		t.Fatalf("container of %s: %v", service, err)
	}
	id := strings.TrimSpace(string(out))
	out, err = exec.Command("docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", id).Output()
	if err != nil {
		t.Fatalf("networks of %s: %v", service, err)
	}
	networks := strings.Fields(string(out))
	for _, n := range networks {
		if out, err := exec.Command("docker", "network", "disconnect", n, id).CombinedOutput(); err != nil {
			t.Fatalf("disconnect %s from %s: %v\n%s", service, n, err, out)
		}
	}
	return func() {
		for _, n := range networks {
			if out, err := exec.Command("docker", "network", "connect", "--alias", service, n, id).CombinedOutput(); err != nil {
				t.Errorf("connect %s to %s: %v\n%s", service, n, err, out)
			}
		}
	}
}

// TestPostgresRestart: after the database restarts, cleanly or after a crash, both nodes serve reads and writes
// again without a restart of their own, and changes made through one node reach the other's caches (the
// notification listener reconnected) well before the cache expiry that otherwise bounds staleness.
func TestPostgresRestart(t *testing.T) {
	t.Run("restart", func(t *testing.T) {
		postgresRestart(t, func() { compose(t, "restart", "postgres") })
	})
	t.Run("crash", func(t *testing.T) {
		postgresRestart(t, func() {
			compose(t, "kill", "postgres")
			// kill returns before the container has stopped; start would find it still running and do nothing.
			composeWait(t, "postgres")
			compose(t, "start", "postgres")
		})
	})
}

func postgresRestart(t *testing.T, restart func()) {
	repo := unique("pg")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))
	if code, b := do(t, "PUT", lb+"/generic/"+repo+"/before.txt", strings.NewReader("before"), admin); code != 201 {
		t.Fatalf("upload: %d %s", code, b)
	}

	restart()
	restarted := time.Now()
	waitReady(t, node1)
	waitReady(t, node2)

	// Pooled connections broken by the restart must not fail requests: every one of these succeeds.
	for i := range 10 {
		for n, node := range []string{node1, node2} {
			p := fmt.Sprintf("/generic/%s/after-%d-%d.txt", repo, n, i)
			if code, b := do(t, "PUT", node+p, strings.NewReader("after"), admin); code != 201 {
				t.Errorf("upload through node %d after the restart: %d %s", n+1, code, b)
			}
			other := []string{node2, node1}[n]
			if code, b := do(t, "GET", other+p, nil, nil); code != 200 || string(b) != "after" {
				t.Errorf("read through the other node after the restart: %d %q", code, b)
			}
		}
	}
	if code, b := do(t, "GET", node2+"/generic/"+repo+"/before.txt", nil, nil); code != 200 || string(b) != "before" {
		t.Errorf("data from before the restart: %d %q", code, b)
	}

	// The change notification reaches node 2: a probe repository, created now, is cached by node 2 (anonymous reads
	// allowed), then node 1 turns its anonymous reads off. Node 2 must refuse anonymous reads within 15 seconds of
	// caching it, half the cache's 30-second life, so only the notification can explain it. The listener reconnects
	// with at most 10 seconds of backoff; by now it has, so a reconnect's cache reset cannot explain it either.
	if wait := 11*time.Second - time.Since(restarted); wait > 0 {
		time.Sleep(wait)
	}
	probe := unique("pgprobe")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, probe))
	if code, b := do(t, "PUT", node1+"/generic/"+probe+"/f.txt", strings.NewReader("f"), admin); code != 201 {
		t.Fatalf("upload to the probe: %d %s", code, b)
	}
	if code, _ := do(t, "GET", node2+"/generic/"+probe+"/f.txt", nil, nil); code != 200 {
		t.Fatalf("anonymous read before the change: %d", code)
	}
	cached := time.Now()
	upd := fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":false}`, probe)
	if code, b := do(t, "PUT", node1+"/api/v1/repositories/"+probe, strings.NewReader(upd), admin); code != 200 {
		t.Fatalf("update the repository: %d %s", code, b)
	}
	for {
		code, _ := do(t, "GET", node2+"/generic/"+probe+"/f.txt", nil, nil)
		if code == 401 {
			break
		}
		if time.Since(cached) > 15*time.Second {
			t.Fatalf("node 2 still serves anonymous reads 15s after caching the repository (%d): no notification", code)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestNodeKilledUnderLoad (docs/ha.md, "Recovery targets"): clients read and write through the load balancer while
// node 1 is killed. Fewer than 1% of the requests fail, and the service is back to normal within 5 seconds of the
// kill: every request that ends later succeeds, in under a second. The load balancer (deploy/compose/nginx.conf)
// retries a request on the other node when its connection fails and then skips the dead node for fail_timeout (5s).
// After that one request tries the dead node again and waits proxy_connect_timeout (500ms) before its retry, so the
// connect timeout must stay under the one-second limit below: at 2s, those retries were slow every 5s for as long
// as the node was down. What can fail is a write that was in flight on the killed node.
func TestNodeKilledUnderLoad(t *testing.T) {
	const (
		failBound     = 0.01
		recoveryBound = 5 * time.Second
		// A request slower than this is not normal service: a second is the limit for a person's flow of thought
		// (Nielsen), and a cache-hit read takes milliseconds.
		slow = time.Second
	)
	repo := unique("killload")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local"}`, repo))
	const seeded = 20
	for i := range seeded {
		p := fmt.Sprintf("/generic/%s/seed-%d.txt", repo, i)
		if code, b := do(t, "PUT", lb+p, strings.NewReader(fmt.Sprint("seed ", i)), admin); code != http.StatusCreated {
			t.Fatalf("seed %s: %d %s", p, code, b)
		}
	}
	t.Cleanup(func() {
		restartNode1(t)
		lbSettled(t)
	})

	type op struct {
		start time.Time
		took  time.Duration
		err   string
	}
	var (
		stop atomic.Bool
		mu   sync.Mutex
		ops  []op
		wg   sync.WaitGroup
	)
	client := &http.Client{Timeout: 30 * time.Second}
	request := func(method, url, body string) (int, string, error) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, url, r)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		return res.StatusCode, string(b), err
	}
	record := func(start time.Time, err string) {
		mu.Lock()
		ops = append(ops, op{start, time.Since(start), err})
		mu.Unlock()
	}
	// Four readers of the seeded files and four writers of new ones, all through the load balancer.
	for c := range 8 {
		wg.Go(func() {
			for i := 0; !stop.Load(); i++ {
				start := time.Now()
				if c%2 == 0 {
					n := (c + i) % seeded
					p := fmt.Sprintf("/generic/%s/seed-%d.txt", repo, n)
					code, b, err := request("GET", lb+p, "")
					if err != nil || code != http.StatusOK || b != fmt.Sprint("seed ", n) {
						record(start, fmt.Sprintf("GET %s: %d %v %.100q", p, code, err, b))
					} else {
						record(start, "")
					}
				} else {
					p := fmt.Sprintf("/generic/%s/c%d/%d.txt", repo, c, i)
					code, b, err := request("PUT", lb+p, fmt.Sprint("client ", c, " file ", i))
					if err != nil || code != http.StatusCreated {
						record(start, fmt.Sprintf("PUT %s: %d %v %.100q", p, code, err, b))
					} else {
						record(start, "")
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}

	time.Sleep(3 * time.Second)
	compose(t, "kill", "stashyard-1")
	killed := time.Now()
	time.Sleep(15 * time.Second)
	stop.Store(true)
	wg.Wait()

	// The service is back to normal when the last request that failed or was slow has ended.
	var failed, before, after int
	var back time.Duration
	var errs []string
	var normalBefore, normalAfter []time.Duration
	var slowest time.Duration
	// The failed share counts the requests the kill could affect: those in flight at the kill or begun after it.
	for _, o := range ops {
		affected := o.start.Add(o.took).After(killed)
		if affected {
			after++
			slowest = max(slowest, o.took)
		}
		abnormal := o.err != "" || o.took > slow
		if o.err != "" && affected {
			failed++
			if len(errs) < 10 {
				errs = append(errs, fmt.Sprintf("%v after the kill: %s", o.start.Sub(killed).Round(time.Millisecond), o.err))
			}
		}
		switch {
		case o.start.Before(killed) && o.start.Add(o.took).Before(killed):
			if abnormal {
				before++
			}
			normalBefore = append(normalBefore, o.took)
		case abnormal:
			back = max(back, o.start.Add(o.took).Sub(killed))
		}
	}
	for _, o := range ops {
		if o.start.After(killed.Add(back)) {
			normalAfter = append(normalAfter, o.took)
		}
	}
	share := float64(failed) / float64(max(after, 1))
	report(t, "%d requests in flight at the kill or after it, %d failed (%.2f%%; target < 1%%); normal again %v after the kill (target 5s); "+
		"p99 %v before the kill, %v once back to normal; slowest request after the kill %v",
		after, failed, 100*share, back.Round(time.Millisecond), percentile(normalBefore, 99).Round(time.Millisecond),
		percentile(normalAfter, 99).Round(time.Millisecond), slowest.Round(time.Millisecond))
	for _, e := range errs {
		t.Log(e)
	}
	if after < 500 {
		t.Errorf("only %d requests in flight at the kill or after it: too few to measure", after)
	}
	if before > 0 {
		t.Errorf("%d requests failed or were slow before the kill", before)
	}
	if share >= failBound {
		t.Errorf("%.2f%% of the requests failed, want < %.0f%%", 100*share, 100*failBound)
	}
	if back > recoveryBound {
		t.Errorf("the service was back to normal %v after the kill, want within %v", back.Round(time.Millisecond), recoveryBound)
	}
}

// TestRollingUpgrade: with the stack started from the previous image, each node in turn is replaced by the image in
// STASHYARD_HA_UPGRADE_IMAGE while clients keep writing and reading through the load balancer. No request fails,
// and everything written before and during the upgrade is readable from both nodes afterwards. Skipped unless the
// variable is set (CI's ha-upgrade job, make test-ha-upgrade).
func TestRollingUpgrade(t *testing.T) {
	image := os.Getenv("STASHYARD_HA_UPGRADE_IMAGE")
	if image == "" {
		t.Skip("STASHYARD_HA_UPGRADE_IMAGE is not set")
	}
	repo := unique("up")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))
	for i := range 20 {
		p := fmt.Sprintf("/generic/%s/old-%d.txt", repo, i)
		if code, b := do(t, "PUT", lb+p, strings.NewReader(fmt.Sprint("old ", i)), admin); code != 201 {
			t.Fatalf("upload before the upgrade: %d %s", code, b)
		}
	}

	// Clients: each writes a file and reads it back through the load balancer, until the upgrade is done.
	var (
		stop             atomic.Bool
		requests, failed atomic.Int64
		mu               sync.Mutex
		written          []string
		failures         []string
		wg               sync.WaitGroup
	)
	client := &http.Client{Timeout: 30 * time.Second}
	call := func(method, url string, body string) (int, string, error) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, url, r)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		return res.StatusCode, string(b), err
	}
	fail := func(format string, args ...any) {
		failed.Add(1)
		mu.Lock()
		if len(failures) < 20 {
			failures = append(failures, fmt.Sprintf(format, args...))
		}
		mu.Unlock()
	}
	for c := range 4 {
		wg.Go(func() {
			for i := 0; !stop.Load(); i++ {
				p := fmt.Sprintf("/generic/%s/new-%d-%d.txt", repo, c, i)
				want := fmt.Sprint("new ", c, " ", i)
				requests.Add(2)
				if code, b, err := call("PUT", lb+p, want); err != nil || code != 201 {
					fail("PUT %s: %d %v %s", p, code, err, b)
					continue
				}
				mu.Lock()
				written = append(written, p)
				mu.Unlock()
				if code, b, err := call("GET", lb+p, ""); err != nil || code != 200 || b != want {
					fail("GET %s: %d %v %q", p, code, err, b)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}

	time.Sleep(2 * time.Second)
	for _, node := range []string{"stashyard-1", "stashyard-2"} {
		composeUp(t, image, node)
		lbSettled(t)
	}
	stop.Store(true)
	wg.Wait()

	report(t, "%d requests during the upgrade, %d failed (target 0)", requests.Load(), failed.Load())
	for _, f := range failures {
		t.Error(f)
	}
	if requests.Load() < 100 {
		t.Errorf("only %d requests during the upgrade", requests.Load())
	}
	for _, node := range []string{node1, node2} {
		for i := range 20 {
			p := fmt.Sprintf("/generic/%s/old-%d.txt", repo, i)
			if code, b := do(t, "GET", node+p, nil, nil); code != 200 || string(b) != fmt.Sprint("old ", i) {
				t.Errorf("%s%s after the upgrade: %d %q", node, p, code, b)
			}
		}
		for _, p := range written {
			if code, _ := do(t, "GET", node+p, nil, nil); code != 200 {
				t.Errorf("%s%s (written during the upgrade): %d", node, p, code)
			}
		}
	}
}
