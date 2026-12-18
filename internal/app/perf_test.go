// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// The performance tests (docs/performance.md) run only with STASHYARD_PERF=1, without the race detector.
// Their sizes and bounds come from the environment, so the PR smoke run and the nightly run share them.

func perfEnabled(t testing.TB) {
	t.Helper()
	if os.Getenv("STASHYARD_PERF") != "1" {
		t.Skip("set STASHYARD_PERF=1 to run the performance tests (docs/performance.md)")
	}
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// perfClient keeps enough idle connections for every simulated client, like separate machines would have.
var perfClient = &http.Client{Transport: &http.Transport{
	MaxIdleConns: 1000, MaxIdleConnsPerHost: 1000, IdleConnTimeout: time.Minute, DisableCompression: true,
}}

// fixture is a node's test data: a pushed image in a local Docker repository, and a remote npm repository and a
// remote generic repository whose metadata and file are already cached.
type fixture struct {
	manifest string // URL of the image manifest (by tag)
	layer    string // URL of the image's 1 MiB layer blob
	packument,
	remoteFile string // URLs of cached remote metadata and a cached 1 MiB remote file
	upload    string // base URL for generic uploads
	layerSize int
}

// newFixture sets up the fixture's repositories on the node at base.
func newFixture(tb testing.TB, base string) *fixture {
	tb.Helper()
	// Before the node shuts down: connections that never carried a request would hold up its shutdown.
	tb.Cleanup(perfClient.CloseIdleConnections)
	n := &node{url: base}
	f := &fixture{layerSize: 1 << 20}

	createRepo(tb, n.url, `{"name":"perf-images","format":"docker","kind":"local","anonymousRead":true}`)
	config := []byte(`{"architecture":"amd64","os":"linux"}`)
	layer := make([]byte, f.layerSize)
	_, _ = rand.Read(layer)
	cfgDigest := perfPushBlob(tb, n.url, "perf-images/app", config)
	layerDigest := perfPushBlob(tb, n.url, "perf-images/app", layer)
	man := imageManifest(cfgDigest, len(config), map[string]int{layerDigest: len(layer)}, nil)
	if r := do(tb, "PUT", n.url+"/v2/perf-images/app/manifests/v1", bytes.NewReader(man), with(admin, "Content-Type", ociManifest)); r.code != 201 {
		tb.Fatalf("push manifest: %d %s", r.code, r.body)
	}
	f.manifest = n.url + "/v2/perf-images/app/manifests/v1"
	f.layer = n.url + "/v2/perf-images/app/blobs/" + layerDigest

	up := newUpstream(tb)
	tgz := bytes.Repeat([]byte("tarball "), 512)
	doc, _ := json.Marshal(map[string]any{
		"name": "perf-lib", "dist-tags": map[string]string{"latest": "1.0.0"},
		"versions": map[string]any{"1.0.0": map[string]any{"name": "perf-lib", "version": "1.0.0",
			"dist": map[string]any{"tarball": up.URL + "/perf-lib/-/perf-lib-1.0.0.tgz", "shasum": ""}}},
	})
	up.files["/perf-lib"] = doc
	up.files["/perf-lib/-/perf-lib-1.0.0.tgz"] = tgz
	file := make([]byte, f.layerSize)
	_, _ = rand.Read(file)
	up.files["/dist/file-1.0.bin"] = file
	createRepo(tb, n.url, fmt.Sprintf(`{"name":"perf-npm","format":"npm","kind":"remote","anonymousRead":true,
		"remote":{"url":%q,"metadataTTL":"1h"}}`, up.URL))
	createRepo(tb, n.url, fmt.Sprintf(`{"name":"perf-files","format":"generic","kind":"remote","anonymousRead":true,
		"remote":{"url":%q}}`, up.URL))
	createRepo(tb, n.url, `{"name":"perf-upload","format":"generic","kind":"local"}`)
	f.packument = n.url + "/npm/perf-npm/perf-lib"
	f.remoteFile = n.url + "/generic/perf-files/dist/file-1.0.bin"
	f.upload = n.url + "/generic/perf-upload/"

	// Warm the cache: later requests are cache hits and never reach the upstream.
	for _, u := range []string{f.packument, f.remoteFile, f.manifest, f.layer} {
		if code, _, err := perfGet(u); err != nil || code != 200 {
			tb.Fatalf("warm %s: %d %v", u, code, err)
		}
	}
	return f
}

func perfPushBlob(tb testing.TB, base, name string, content []byte) string {
	tb.Helper()
	h := sha256.Sum256(content)
	d := "sha256:" + hex.EncodeToString(h[:])
	if r := do(tb, "POST", base+"/v2/"+name+"/blobs/uploads/?digest="+d, bytes.NewReader(content), admin); r.code != 201 {
		tb.Fatalf("push blob: %d %s", r.code, r.body)
	}
	return d
}

// perfGet fetches url as the admin, reads the whole body, and returns the status and body size.
func perfGet(url string) (int, int64, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Authorization", admin["Authorization"])
	req.Header.Set("Accept", ociManifest)
	res, err := perfClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	n, err := io.Copy(io.Discard, res.Body)
	return res.StatusCode, n, err
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(p*float64(len(sorted))+0.5) - 1
	return sorted[min(max(i, 0), len(sorted)-1)]
}

// pullKinds names the requests of one pull.
var pullKinds = []string{"manifest (cache-hit metadata)", "npm packument (cache-hit remote metadata)", "layer blob, 1 MiB"}

// pullLoad runs clients concurrent clients for rounds pulls each. With interval > 0 each client starts a pull at
// most once per interval (a client that is busy longer starts the next one right away); with 0 they pull back to
// back. It returns the sorted latencies per kind of request, the number of failed requests and the elapsed time.
func pullLoad(t *testing.T, f *fixture, clients, rounds int, interval time.Duration) ([][]time.Duration, int64, time.Duration) {
	urls := []string{f.manifest, f.packument, f.layer}
	lat := make([][]time.Duration, len(urls))
	var mu sync.Mutex
	var failures atomic.Int64
	start := time.Now()
	var wg sync.WaitGroup
	for c := range clients {
		wg.Go(func() {
			own := make([][]time.Duration, len(urls))
			var tick <-chan time.Time
			if interval > 0 {
				// Spread the clients' start over one interval, as independent clients would be.
				time.Sleep(interval * time.Duration(c) / time.Duration(clients))
				tk := time.NewTicker(interval)
				defer tk.Stop()
				tick = tk.C
			}
			for r := range rounds {
				if tick != nil && r > 0 {
					<-tick
				}
				for i, u := range urls {
					t0 := time.Now()
					code, _, err := perfGet(u)
					own[i] = append(own[i], time.Since(t0))
					if err != nil || code != http.StatusOK {
						if failures.Add(1) <= 5 {
							t.Errorf("GET %s: %d %v", u, code, err)
						}
					}
				}
			}
			mu.Lock()
			for i := range urls {
				lat[i] = append(lat[i], own[i]...)
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	for i := range lat {
		slices.Sort(lat[i])
	}
	return lat, failures.Load(), time.Since(start)
}

func logLatencies(t *testing.T, phase string, lat [][]time.Duration, elapsed time.Duration) {
	t.Helper()
	total := 0
	for i, l := range lat {
		total += len(l)
		t.Logf("%s: %-42s n=%d p50=%v p95=%v p99=%v max=%v", phase, pullKinds[i], len(l), percentile(l, .50).Round(time.Microsecond),
			percentile(l, .95).Round(time.Microsecond), percentile(l, .99).Round(time.Microsecond), l[len(l)-1].Round(time.Microsecond))
	}
	t.Logf("%s: %d requests in %v, %.0f requests/s", phase, total, elapsed.Round(time.Millisecond), float64(total)/elapsed.Seconds())
}

// TestPerfConcurrentPulls runs STASHYARD_PERF_CLIENTS concurrent clients (default 100) against one node in its
// own process, limited like the small node of requirements §12 ("100+ concurrent clients pulling images per node
// with 2 vCPU / 4 GB RAM"): GOMAXPROCS=STASHYARD_PERF_NODE_CPUS (default 2) and a 4 GiB peak RSS bound. The
// clients run in this process, on the other CPUs. Each pull is three requests: an image manifest, a cached npm
// packument (both cache-hit metadata) and the image's 1 MiB layer.
//
//   - Paced: every client pulls STASHYARD_PERF_RATE times a second (default 5, so 100 clients make 1500 requests
//     a second), STASHYARD_PERF_REQUESTS times (default 50). The p99 of each kind of metadata request must be under
//     STASHYARD_PERF_P99_MS (default 50): the latency target of requirements §12.
//   - Saturated: the same clients pull back to back, so 100 requests are always in flight. The p99 of each kind of
//     metadata request must be under STASHYARD_PERF_SATURATED_P99_MS (default 100; docs/performance.md explains
//     the headroom), which catches contention that only shows under full load.
//
// Every request must succeed in both phases.
func TestPerfConcurrentPulls(t *testing.T) {
	perfEnabled(t)
	base, pid := perfNode(t)
	f := newFixture(t, base)
	clients, rounds := envInt("STASHYARD_PERF_CLIENTS", 100), envInt("STASHYARD_PERF_REQUESTS", 50)
	rate := envInt("STASHYARD_PERF_RATE", 5)
	ms := func(name string, def int) time.Duration { return time.Duration(envInt(name, def)) * time.Millisecond }

	for _, phase := range []struct {
		name     string
		interval time.Duration
		limit    time.Duration
	}{
		{"paced", time.Second / time.Duration(rate), ms("STASHYARD_PERF_P99_MS", 50)},
		{"saturated", 0, ms("STASHYARD_PERF_SATURATED_P99_MS", 100)},
	} {
		lat, failed, elapsed := pullLoad(t, f, clients, rounds, phase.interval)
		logLatencies(t, phase.name, lat, elapsed)
		for i := range 2 {
			if p99 := percentile(lat[i], .99); p99 > phase.limit {
				t.Errorf("%s: %s: p99 %v over the %v bound", phase.name, pullKinds[i], p99, phase.limit)
			}
		}
		if failed > 0 {
			t.Errorf("%s: %d requests failed", phase.name, failed)
		}
	}

	if rss, ok := peakRSS(pid); ok {
		t.Logf("node peak RSS %.0f MiB", float64(rss)/(1<<20))
		if rss > 4<<30 {
			t.Errorf("node peak RSS %.0f MiB, over the 4 GiB of requirements §12", float64(rss)/(1<<20))
		}
	}
}

// peakRSS reads a process's peak resident set size (Linux only).
func peakRSS(pid int) (uint64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			kb, err := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")), 10, 64)
			return kb << 10, err == nil
		}
	}
	return 0, false
}

const perfNodeURL = "STASHYARD_PERF_NODE_URL="

// perfNode starts a node in a child process (this test binary, running TestPerfNodeProcess) with GOMAXPROCS set to
// STASHYARD_PERF_NODE_CPUS (default 2), and returns its base URL and process ID. It stops when the test ends.
func perfNode(t *testing.T) (string, int) {
	t.Helper()
	return perfNodeWith(t, dbtest.URL(t))
}

// perfNodeWith is perfNode on the database at dbURL, with extra environment variables for the node process
// (STASHYARD_PERF_NODE_ARTIFACTORY=1 turns the Artifactory-compatible API on).
func perfNodeWith(t *testing.T, dbURL string, env ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPerfNodeProcess$", "-test.count=1") //nolint:gosec // G204: this test binary
	cmd.Env = append(append(os.Environ(),
		"STASHYARD_PERF_NODE=1",
		"STASHYARD_PERF_NODE_DB="+dbURL,
		"STASHYARD_PERF_NODE_DATA="+t.TempDir(),
		"GOMAXPROCS="+strconv.Itoa(envInt("STASHYARD_PERF_NODE_CPUS", 2))), env...)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		perfClient.CloseIdleConnections()
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	urlc := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if u, ok := strings.CutPrefix(sc.Text(), perfNodeURL); ok {
				urlc <- u
			}
		}
		close(urlc)
	}()
	select {
	case u, ok := <-urlc:
		if !ok {
			t.Fatal("the node process exited before it listened")
		}
		return u, cmd.Process.Pid
	case <-time.After(60 * time.Second):
		t.Fatal("the node process did not start listening within a minute")
	}
	return "", 0
}

// TestPerfNodeProcess is the node process of perfNode, not a test of its own: it serves until interrupted.
func TestPerfNodeProcess(t *testing.T) {
	if os.Getenv("STASHYARD_PERF_NODE") != "1" {
		t.Skip("the node process of TestPerfConcurrentPulls")
	}
	cfg := config.Default()
	cfg.Node.ID = "perf-node"
	cfg.Database.URL = os.Getenv("STASHYARD_PERF_NODE_DB")
	cfg.Database.MaxConns = 32 // the production default
	cfg.Storage.Filesystem.Path = os.Getenv("STASHYARD_PERF_NODE_DATA")
	cfg.Auth.BootstrapToken = token
	cfg.Secrets.Key = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	cfg.Server.ShutdownTimeout = 5 * time.Second
	cfg.Vulnerabilities.OSV.URL = ""
	// Each answer's phases, which TestPerfServerPaths logs for a sample over its bound.
	cfg.Server.ServerTiming = true
	if os.Getenv("STASHYARD_PERF_NODE_ARTIFACTORY") == "1" {
		cfg.Server.PublicURL = "http://perf.example.org"
		cfg.Artifactory.Enabled = true
		// The tests send searches far faster than one client would: the per-caller search limit is not measured.
		cfg.Artifactory.Search.Rate = config.ArtifactoryRate{PerSecond: 1000000, Burst: 1000000}
		// The largest listing cap, so that TestPerfServerPaths lists a whole 1M-file repository: past the default
		// cap (100,000), a listing reads in statements of 100,001 files.
		cfg.Artifactory.Listing.MaxEntries = 1_000_000
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	a, err := app.New(ctx, cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%shttp://%s\n", perfNodeURL, ln.Addr()) //nolint:forbidigo // read by perfNode
	if err := a.Run(ctx, ln); err != nil {
		t.Error(err)
	}
}

// pattern is an endless reader of a repeated random block: blobs of any size without storing them anywhere.
type pattern struct {
	block []byte
	off   int
}

func newPattern() *pattern {
	b := make([]byte, 1<<20)
	_, _ = rand.Read(b)
	return &pattern{block: b}
}

func (p *pattern) Read(b []byte) (int, error) {
	n := copy(b, p.block[p.off:])
	p.off = (p.off + n) % len(p.block)
	return n, nil
}

// memSampler records the peak heap in use while it runs.
type memSampler struct {
	base, peak uint64
	stop       chan struct{}
	done       chan struct{}
}

func sampleMemory() *memSampler {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	s := &memSampler{base: ms.HeapInuse, peak: ms.HeapInuse, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-tick.C:
				runtime.ReadMemStats(&ms)
				s.peak = max(s.peak, ms.HeapInuse)
			}
		}
	}()
	return s
}

// growth stops sampling and returns how far the heap grew above where it started.
func (s *memSampler) growth() uint64 {
	close(s.stop)
	<-s.done
	return s.peak - s.base
}

// TestPerfLargeBlobMemory uploads a STASHYARD_PERF_BLOB_MB blob (default 512) to a Docker repository in two
// chunks (POST, PATCH, PATCH, PUT, as docker push does for resumable uploads), downloads it, and checks the
// digest. The node runs in this process: its heap may not grow by more than STASHYARD_PERF_MEM_MB (default 64)
// during either transfer, so blobs are streamed and never held in memory.
func TestPerfLargeBlobMemory(t *testing.T) {
	perfEnabled(t)
	size := int64(envInt("STASHYARD_PERF_BLOB_MB", 512)) << 20
	bound := uint64(envInt("STASHYARD_PERF_MEM_MB", 64)) << 20
	n := cluster(t, 1)[0]
	t.Cleanup(perfClient.CloseIdleConnections)
	createRepo(t, n.url, `{"name":"perf-big","format":"docker","kind":"local"}`)
	ctx := context.Background()

	send := func(method, url string, body io.Reader, length int64, hdr map[string]string) (int, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, url, body)
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = length
		for k, v := range with(admin, "Content-Type", "application/octet-stream") {
			req.Header.Set(k, v)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := perfClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode, res.Header
	}

	// Upload in two chunks while hashing what was sent.
	h := sha256.New()
	src := io.TeeReader(newPattern(), h)
	mem := sampleMemory()
	start := time.Now()
	code, hdr := send("POST", n.url+"/v2/perf-big/app/blobs/uploads/", nil, 0, nil)
	if code != http.StatusAccepted {
		t.Fatalf("start upload: %d", code)
	}
	loc := hdr.Get("Location")
	half := size / 2
	for _, c := range [][2]int64{{0, half}, {half, size}} {
		code, hdr = send("PATCH", n.url+loc, io.LimitReader(src, c[1]-c[0]), c[1]-c[0],
			map[string]string{"Content-Range": fmt.Sprintf("%d-%d", c[0], c[1]-1)})
		if code != http.StatusAccepted {
			t.Fatalf("PATCH %d-%d: %d", c[0], c[1]-1, code)
		}
		loc = hdr.Get("Location")
	}
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	sep := "?"
	if strings.Contains(loc, "?") {
		sep = "&"
	}
	if code, _ = send("PUT", n.url+loc+sep+"digest="+digest, nil, 0, nil); code != http.StatusCreated {
		t.Fatalf("finish upload: %d", code)
	}
	up := time.Since(start)
	upGrowth := mem.growth()

	// Download and verify.
	mem = sampleMemory()
	start = time.Now()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, n.url+"/v2/perf-big/app/blobs/"+digest, nil)
	req.Header.Set("Authorization", admin["Authorization"])
	resp, err := perfClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	h.Reset()
	got, err := io.Copy(h, resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || got != size || "sha256:"+hex.EncodeToString(h.Sum(nil)) != digest {
		t.Fatalf("download: %d, %d of %d bytes, %v", resp.StatusCode, got, size, err)
	}
	down := time.Since(start)
	downGrowth := mem.growth()

	mib := float64(size) / (1 << 20)
	t.Logf("upload   %.0f MiB in %v (%.0f MiB/s), heap growth %.1f MiB", mib, up.Round(time.Millisecond), mib/up.Seconds(), float64(upGrowth)/(1<<20))
	t.Logf("download %.0f MiB in %v (%.0f MiB/s), heap growth %.1f MiB", mib, down.Round(time.Millisecond), mib/down.Seconds(), float64(downGrowth)/(1<<20))
	if upGrowth > bound || downGrowth > bound {
		t.Errorf("heap grew by %.1f MiB (upload) and %.1f MiB (download), over the %d MiB bound",
			float64(upGrowth)/(1<<20), float64(downGrowth)/(1<<20), bound>>20)
	}
}

// TestPerfCacheHitNetworkSpeed checks requirements §12, "a cache hit for a blob streams at network speed with
// constant memory". A STASHYARD_PERF_NET_MB file (default 512) is cached by a remote generic repository, then
// downloaded from the cache. Network speed is what this machine's loopback delivers for the same size, measured
// in the same test: net/http's file server sending a file of that size from the same filesystem. The cache hit
// must reach STASHYARD_PERF_NET_PERCENT (default 70) percent of it, so the bound holds on any runner, and the
// node's heap may not grow by more than STASHYARD_PERF_MEM_MB (default 64) while it streams. Each side is
// measured five times, interleaved, and its median run counts, so neither one lucky run nor one disturbed by a
// noisy neighbour decides.
func TestPerfCacheHitNetworkSpeed(t *testing.T) {
	perfEnabled(t)
	size := int64(envInt("STASHYARD_PERF_NET_MB", 512)) << 20
	percent := envInt("STASHYARD_PERF_NET_PERCENT", 70)
	bound := uint64(envInt("STASHYARD_PERF_MEM_MB", 64)) << 20
	n := cluster(t, 1)[0]
	t.Cleanup(perfClient.CloseIdleConnections)

	// The upstream generates the file as it sends it.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		_, _ = io.Copy(w, io.LimitReader(newPattern(), size))
	}))
	t.Cleanup(up.Close)
	createRepo(t, n.url, fmt.Sprintf(`{"name":"perf-net","format":"generic","kind":"remote","remote":{"url":%q}}`, up.URL))
	hit := n.url + "/generic/perf-net/big.bin"

	// The baseline: the same number of bytes from a file, as plainly as Go serves them.
	f, err := os.Create(t.TempDir() + "/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, io.LimitReader(newPattern(), size)); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, f.Name()) }))
	t.Cleanup(plain.Close)

	// fetch downloads url and returns the time it took and the body's digest.
	fetch := func(url string) (time.Duration, string) {
		t.Helper()
		h := sha256.New()
		start := time.Now()
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("Authorization", admin["Authorization"])
		res, err := perfClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.Copy(h, res.Body)
		_ = res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || got != size {
			t.Fatalf("GET %s: %d, %d of %d bytes, %v", url, res.StatusCode, got, size, err)
		}
		return time.Since(start), hex.EncodeToString(h.Sum(nil))
	}

	_, first := fetch(hit) // the miss: fetched from the upstream and cached
	const runs = 5
	var plainRuns, hitRuns []time.Duration
	var growth uint64
	for range runs {
		d, _ := fetch(plain.URL)
		plainRuns = append(plainRuns, d)
		mem := sampleMemory()
		d, sum := fetch(hit)
		growth = max(growth, mem.growth())
		if sum != first {
			t.Fatalf("the cache hit sent other bytes than the miss")
		}
		hitRuns = append(hitRuns, d)
	}
	median := func(ds []time.Duration) time.Duration {
		slices.Sort(ds)
		return ds[len(ds)/2]
	}
	t.Logf("file server runs %v, cache hit runs %v", plainRuns, hitRuns)
	medPlain, medHit := median(plainRuns), median(hitRuns)
	mib := float64(size) / (1 << 20)
	rate := func(d time.Duration) float64 { return mib / d.Seconds() }
	t.Logf("network speed (file server) %.0f MiB/s, cache hit %.0f MiB/s (%.0f%%), heap growth %.1f MiB",
		rate(medPlain), rate(medHit), 100*rate(medHit)/rate(medPlain), float64(growth)/(1<<20))
	if rate(medHit) < float64(percent)/100*rate(medPlain) {
		t.Errorf("a cache hit streamed at %.0f MiB/s, under %d%% of the %.0f MiB/s network speed",
			rate(medHit), percent, rate(medPlain))
	}
	if growth > bound {
		t.Errorf("heap grew by %.1f MiB during a cache hit, over the %d MiB bound", float64(growth)/(1<<20), bound>>20)
	}
}
