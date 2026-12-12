// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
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

// fixture is one node with a pushed image in a local Docker repository and a remote npm repository and a remote
// generic repository whose metadata and file are already cached.
type fixture struct {
	node     *node
	manifest string // URL of the image manifest (by tag)
	layer    string // URL of the image's 1 MiB layer blob
	packument,
	remoteFile string // URLs of cached remote metadata and a cached 1 MiB remote file
	upload    string // base URL for generic uploads
	layerSize int
}

func newFixture(tb testing.TB) *fixture {
	tb.Helper()
	nodes := clusterWith(tb, 1, func(c *config.Config) { c.Database.MaxConns = 32 }) // the production default
	n := nodes[0]
	// Before the node shuts down: connections that never carried a request would hold up its shutdown.
	tb.Cleanup(perfClient.CloseIdleConnections)
	f := &fixture{node: n, layerSize: 1 << 20}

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

// TestPerfConcurrentPulls runs STASHYARD_PERF_CLIENTS concurrent clients (default 100) against one node. Each pull
// is three requests: an image manifest, a cached npm packument (both cache-hit metadata) and the image's 1 MiB layer.
//
//   - Paced: every client pulls STASHYARD_PERF_RATE times a second (default 5, so 100 clients make 1500 requests
//     a second), STASHYARD_PERF_REQUESTS times (default 50). The p99 of each kind of metadata request must be under
//     STASHYARD_PERF_P99_MS (default 50): the latency target of requirements §12.
//   - Saturated: the same clients pull back to back, which measures the node's capacity. Latency there is
//     queueing (clients / throughput), so it is reported, not gated; every request must still succeed.
func TestPerfConcurrentPulls(t *testing.T) {
	perfEnabled(t)
	f := newFixture(t)
	clients, rounds := envInt("STASHYARD_PERF_CLIENTS", 100), envInt("STASHYARD_PERF_REQUESTS", 50)
	rate := envInt("STASHYARD_PERF_RATE", 5)
	limit := time.Duration(envInt("STASHYARD_PERF_P99_MS", 50)) * time.Millisecond

	lat, failed, elapsed := pullLoad(t, f, clients, rounds, time.Second/time.Duration(rate))
	logLatencies(t, "paced", lat, elapsed)
	for i := range 2 {
		if p99 := percentile(lat[i], .99); p99 > limit {
			t.Errorf("%s: p99 %v over the %v target", pullKinds[i], p99, limit)
		}
	}
	if failed > 0 {
		t.Errorf("paced: %d requests failed", failed)
	}

	lat, failed, elapsed = pullLoad(t, f, clients, rounds, 0)
	logLatencies(t, "saturated", lat, elapsed)
	if failed > 0 {
		t.Errorf("saturated: %d requests failed", failed)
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
