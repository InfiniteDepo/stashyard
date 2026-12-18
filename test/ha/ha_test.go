// SPDX-License-Identifier: Apache-2.0

//go:build ha

// Package ha runs multi-node tests against the docker compose stack in deploy/compose (requirements §13 layer 7).
//
//	docker compose -f deploy/compose/docker-compose.yml up -d --build --wait
//	go test -tags ha -count=1 ./test/ha/...
package ha

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

var (
	lb      = env("STASHYARD_HA_LB", "http://127.0.0.1:8080")
	node1   = env("STASHYARD_HA_NODE1", "http://127.0.0.1:8081")
	node2   = env("STASHYARD_HA_NODE2", "http://127.0.0.1:8082")
	token   = env("STASHYARD_BOOTSTRAP_TOKEN", "local-dev-token")
	project = env("STASHYARD_HA_COMPOSE_PROJECT", "stashyard")
	// upstream is the fake upstream's control API from the test's side; nodes reach it as upstreamInternal.
	upstream         = env("STASHYARD_HA_UPSTREAM", "http://127.0.0.1:8090")
	upstreamInternal = env("STASHYARD_HA_UPSTREAM_INTERNAL", "http://fakeupstream:8080")
	admin            = map[string]string{"Authorization": "Bearer " + token}
)

func do(t *testing.T, method, url string, body io.Reader, hdr map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func unique(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%x", prefix, b)
}

func createRepo(t *testing.T, body string) {
	t.Helper()
	if code, b := do(t, "POST", lb+"/api/v1/repositories", strings.NewReader(body), admin); code != 201 {
		t.Fatalf("create repo: %d %s", code, b)
	}
}

func compose(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-p", project}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
}

func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		res, err := http.Get(url + "/readyz")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready", url)
}

func TestReadAfterWriteAcrossNodes(t *testing.T) {
	repo := unique("raw")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))
	for i := range 25 {
		content := fmt.Appendf(nil, "content %d of %s", i, repo)
		path := fmt.Sprintf("/generic/%s/f/%d", repo, i)
		writer, reader := node1, node2
		if i%2 == 1 {
			writer, reader = node2, node1
		}
		if code, b := do(t, "PUT", writer+path, bytes.NewReader(content), admin); code != 201 {
			t.Fatalf("upload: %d %s", code, b)
		}
		if code, b := do(t, "GET", reader+path, nil, nil); code != 200 || !bytes.Equal(b, content) {
			t.Fatalf("read on the other node right after upload: %d %q", code, b)
		}
	}
}

// TestSingleFlightThroughTwoNodes: 10 clients through both nodes ask for one uncached upstream file at once; the
// upstream sees one request.
func TestSingleFlightThroughTwoNodes(t *testing.T) { checkSingleFlight(t) }

// checkSingleFlight asks for one uncached upstream file through both nodes at once and checks the upstream sees
// one request.
func checkSingleFlight(t *testing.T) {
	t.Helper()
	payload := bytes.Repeat([]byte("x"), 1<<20)
	file := unique("big") + ".bin"
	if code, b := do(t, "PUT", upstream+"/_seed/"+file+"?delay=500ms", bytes.NewReader(payload), nil); code != 204 {
		t.Fatalf("seed upstream: %d %s", code, b)
	}
	repo := unique("sf")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`, repo, upstreamInternal+"/files"))

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			node := node1
			if i%2 == 1 {
				node = node2
			}
			code, b := do(t, "GET", fmt.Sprintf("%s/generic/%s/%s", node, repo, file), nil, nil)
			if code != 200 || !bytes.Equal(b, payload) {
				t.Errorf("client %d: %d, %d bytes", i, code, len(b))
			}
		})
	}
	wg.Wait()
	if _, b := do(t, "GET", upstream+"/_hits/"+file, nil, nil); string(b) != "1" {
		t.Errorf("upstream contacted %s times, want 1", b)
	}
}

// TestNodeKilledMidUpload: killing the node that is receiving an upload leaves no artifact behind, and the other
// node keeps serving.
func TestNodeKilledMidUpload(t *testing.T) {
	repo := unique("kill")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))
	path := fmt.Sprintf("/generic/%s/half.bin", repo)

	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	uploadCtx, cancelUpload := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelUpload()
	go func() {
		req, _ := http.NewRequestWithContext(uploadCtx, http.MethodPut, node1+path, pr)
		req.Header.Set("Authorization", "Bearer "+token)
		req.ContentLength = 64 << 20
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusCreated {
				err = fmt.Errorf("upload unexpectedly succeeded")
			}
		}
		errc <- err
	}()
	chunk := make([]byte, 1<<20)
	for range 8 {
		if _, err := pw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	compose(t, "kill", "stashyard-1")
	_ = pw.CloseWithError(io.ErrUnexpectedEOF)
	if err := <-errc; err == nil {
		t.Error("client should see the upload fail")
	}

	if code, _ := do(t, "GET", node2+path, nil, nil); code != 404 {
		t.Errorf("half-written upload visible on node 2: %d", code)
	}
	// The load balancer routes around the dead node, for reads and writes.
	for i := range 6 {
		p := fmt.Sprintf("/generic/%s/while-down-%d", repo, i)
		if code, b := do(t, "PUT", lb+p, strings.NewReader("ok"), admin); code != 201 {
			t.Errorf("upload via LB with node 1 down: %d %s", code, b)
		}
	}

	compose(t, "start", "stashyard-1")
	waitReady(t, node1)
	if code, b := do(t, "GET", node1+fmt.Sprintf("/generic/%s/while-down-0", repo), nil, nil); code != 200 || string(b) != "ok" {
		t.Errorf("restarted node reads data written while it was down: %d %q", code, b)
	}
}

// TestCleanupRunsOncePerRepository: both nodes are asked to run the same repository's cleanup at the same time,
// repeatedly. Runs never overlap, so every artifact is deleted exactly once and no run fails.
func TestCleanupRunsOncePerRepository(t *testing.T) { checkCleanupRunsOnce(t) }

// checkCleanupRunsOnce runs one repository's cleanup from both nodes at once, repeatedly, and checks the runs never
// overlapped.
func checkCleanupRunsOnce(t *testing.T) {
	t.Helper()
	repo := unique("cleanup")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"cleanup":{"default":{"action":"cleanup","keepLatest":1}}}`, repo))
	for i := range 20 {
		if code, b := do(t, "PUT", fmt.Sprintf("%s/generic/%s/builds/%02d.zip", lb, repo, i), strings.NewReader(fmt.Sprint(i)), admin); code != 201 {
			t.Fatalf("upload: %d %s", code, b)
		}
		time.Sleep(5 * time.Millisecond) // distinct upload times: the newest file is kept
	}
	var wg sync.WaitGroup
	for i := range 10 {
		node := []string{node1, node2}[i%2]
		wg.Go(func() {
			if code, b := do(t, "POST", node+"/api/v1/repositories/"+repo+"/cleanup/run", nil, admin); code != 202 {
				t.Errorf("run: %d %s", code, b)
			}
		})
	}
	wg.Wait()
	var runs struct {
		Runs []struct {
			State   string
			Trashed int
		}
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		code, b := do(t, "GET", lb+"/api/v1/repositories/"+repo+"/cleanup/runs?limit=100", nil, admin)
		if code != 200 {
			t.Fatalf("runs: %d %s", code, b)
		}
		_ = json.Unmarshal(b, &runs)
		busy := false
		for _, r := range runs.Runs {
			busy = busy || r.State == "running"
		}
		_, jb := do(t, "GET", lb+"/api/v1/repositories/"+repo+"/artifacts", nil, admin)
		if !busy && len(runs.Runs) > 0 && bytes.Count(jb, []byte(`"path"`)) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cleanup did not settle: %+v %s", runs, jb)
		}
		time.Sleep(200 * time.Millisecond)
	}
	total := 0
	for _, r := range runs.Runs {
		if r.State != "succeeded" {
			t.Errorf("run %+v", r)
		}
		total += r.Trashed
	}
	if total != 19 {
		t.Errorf("trashed %d in %d runs, want 19", total, len(runs.Runs))
	}
	_, b := do(t, "GET", lb+"/api/v1/repositories/"+repo+"/trash?limit=1000", nil, admin)
	if n := bytes.Count(b, []byte(`"path"`)); n != 19 {
		t.Errorf("trash entries = %d", n)
	}
}

// metric returns the value of one sample from a node's /metrics, or 0 if it is not exported yet.
func metric(t *testing.T, node, sample string) float64 {
	t.Helper()
	code, b := do(t, "GET", node+"/metrics", nil, admin)
	if code != 200 {
		t.Fatalf("metrics on %s: %d", node, code)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, sample+" "); ok {
			var f float64
			if _, err := fmt.Sscan(v, &f); err != nil {
				t.Fatalf("metric %s: %q", sample, line)
			}
			return f
		}
	}
	return 0
}

// TestBlobDiskCacheAcrossNodes: node-2 serves hot blobs from its disk cache, and a cached blob never makes it
// serve stale or deleted content written through node-1.
func TestBlobDiskCacheAcrossNodes(t *testing.T) {
	const hit = `stashyard_blob_cache_requests_total{result="hit"}`
	repo := unique("cache")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true,"local":{"allowOverwrite":true}}`, repo))
	path := "/generic/" + repo + "/f.bin"
	v1 := fmt.Appendf(nil, "version 1 of %s", repo)
	if code, b := do(t, "PUT", node1+path, bytes.NewReader(v1), admin); code != 201 {
		t.Fatalf("upload: %d %s", code, b)
	}
	if code, b := do(t, "GET", node2+path, nil, nil); code != 200 || !bytes.Equal(b, v1) {
		t.Fatalf("first read on node-2: %d %q", code, b)
	}
	before := metric(t, node2, hit)
	for range 3 {
		if code, b := do(t, "GET", node2+path, nil, nil); code != 200 || !bytes.Equal(b, v1) {
			t.Fatalf("cached read on node-2: %d %q", code, b)
		}
	}
	if code, b := do(t, "GET", node2+path, nil, map[string]string{"Range": "bytes=0-6"}); code != 206 || string(b) != "version" {
		t.Fatalf("cached range read on node-2: %d %q", code, b)
	}
	if got := metric(t, node2, hit) - before; got < 4 {
		t.Errorf("node-2 cache hits went up by %v, want at least 4", got)
	}

	// Overwritten and then deleted through node-1: node-2 follows at once.
	v2 := fmt.Appendf(nil, "version 2 of %s, longer", repo)
	if code, b := do(t, "PUT", node1+path, bytes.NewReader(v2), admin); code != 201 {
		t.Fatalf("overwrite: %d %s", code, b)
	}
	if code, b := do(t, "GET", node2+path, nil, nil); code != 200 || !bytes.Equal(b, v2) {
		t.Fatalf("read on node-2 after overwrite: %d %q", code, b)
	}
	if code, b := do(t, "DELETE", node1+path, nil, admin); code != 204 {
		t.Fatalf("delete: %d %s", code, b)
	}
	if code, _ := do(t, "GET", node2+path, nil, nil); code != 404 {
		t.Fatalf("read on node-2 after delete: %d, want 404", code)
	}
}

// report records a recovery-time result (docs/ha.md, "Recovery targets"): in the test's log, and as a line of the
// CI job's summary when GITHUB_STEP_SUMMARY names one, so each run shows the measured value next to its target.
func report(t *testing.T, format string, args ...any) {
	t.Helper()
	line := fmt.Sprintf(format, args...)
	t.Log(line)
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Logf("job summary: %v", err)
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = fmt.Fprintf(f, "- %s: %s\n", t.Name(), line)
}

// percentile is the nearest-rank percentile p (0-100) of ds; 0 without samples.
func percentile(ds []time.Duration, p float64) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	i := int(math.Ceil(p/100*float64(len(s)))) - 1
	return s[max(0, min(i, len(s)-1))]
}
