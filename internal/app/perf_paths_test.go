// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// TestPerfServerPaths checks the latency targets of the paths TestPerfConcurrentPulls does not cover (requirements
// §12, docs/performance.md "Targets"), against one node in its own process with GOMAXPROCS=STASHYARD_PERF_NODE_CPUS
// (default 2), measured the same way: STASHYARD_PERF_PATH_CLIENTS concurrent clients (default 8) make
// STASHYARD_PERF_PATH_REQUESTS requests each (default 25) of every kind, and the p99 of each kind must be under its
// bound. The data comes from test/perf/seed.sql: a generic repository of STASHYARD_PERF_FILES files (default 100,000;
// 1,000,000 nightly) in folders of 1,000, every tenth with a property, and a Maven repository of a tenth as many.
//
//   - Uploads of 1 MiB (generic PUT, npm publish, Maven deploy, OCI blob and manifest): p99 under 100 ms, with one
//     uploader per node CPU and STASHYARD_PERF_UPLOADS (400) of each kind. Over loopback the transfer takes about a millisecond, so this is the server's overhead.
//   - Folder listing and file and folder info (the portal's tree, /artifactory/api/storage) of a 1,000-file folder:
//     p99 under 100 ms.
//   - Searches (the portal's, and the Artifactory artifact, property, checksum and GAVC searches) over every file,
//     and AQL and the artifact search with names matching every file (*, *.bin): p99 under 300 ms.
//   - The Artifactory-compatible API's ping, repository list and file GET and HEAD: p99 under 50 ms, the cache-hit
//     target of the native endpoints.
//   - Under /artifactory, a repository the caller may not read answers in the same time as one that does not exist
//     (ADR 0020): the median of paired differences is at most 10µs or a twentieth of the faster median, below one
//     extra database query. (The native /api/v1 answers 403 for a repository that exists, by design, so it is not
//     compared.)
func TestPerfServerPaths(t *testing.T) {
	perfEnabled(t)
	dbURL := dbtest.URL(t)
	base, _ := perfNodeWith(t, dbURL, "STASHYARD_PERF_NODE_ARTIFACTORY=1")
	t.Cleanup(perfClient.CloseIdleConnections)
	files := envInt("STASHYARD_PERF_FILES", 100_000)
	files -= files % 1000
	folders := files / 1000
	// At most 100,000: the fixture's Maven paths number artifacts in four digits (lib0000 to lib9999, ten versions each).
	mavenFiles := min(max(files/10, 10), 100_000)
	clients, rounds := envInt("STASHYARD_PERF_PATH_CLIENTS", 8), envInt("STASHYARD_PERF_PATH_REQUESTS", 25)

	for _, body := range []string{
		`{"name":"perf-big","format":"generic","kind":"local"}`,
		`{"name":"perf-mvn","format":"maven","kind":"local"}`,
		`{"name":"perf-up","format":"generic","kind":"local"}`,
		`{"name":"perf-npm-up","format":"npm","kind":"local"}`,
		`{"name":"perf-mvn-up","format":"maven","kind":"local"}`,
		`{"name":"perf-oci","format":"docker","kind":"local"}`,
	} {
		createRepo(t, base, body)
	}
	seedPerf(t, dbURL, files, mavenFiles)

	// A small file with content, for file GET and HEAD.
	small := make([]byte, 4096)
	_, _ = rand.Read(small)
	mustDo(t, 201, "PUT", base+"/generic/perf-up/small/file.bin", string(small), admin)
	// A user who may read nothing, for the hidden-or-missing check.
	mustDo(t, 201, "POST", base+"/api/v1/users", `{"username":"perf-nobody","password":"`+userPW+`"}`, admin)
	nobody := map[string]string{"Authorization": "Bearer " + newKey(t, base, "perf-nobody")}

	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	folder := func(i int) string { return fmt.Sprintf("d%04d", (i*7919)%folders) }
	textCT := map[string]string{"Content-Type": "text/plain"}
	file := func(i int) (dir, name string) { return folder(i), fmt.Sprintf("f%04d.bin", (i*104729)%1000) }

	t.Run("uploads", func(t *testing.T) {
		layer := make([]byte, 1<<20)
		_, _ = rand.Read(layer)
		cfg := []byte(`{"architecture":"amd64","os":"linux"}`)
		cfgDigest := perfPushBlob(t, base, "perf-oci/app", cfg)
		layerDigest := perfPushBlob(t, base, "perf-oci/app", layer)
		mib := func() []byte { b := make([]byte, 1<<20); _, _ = rand.Read(b); return b }
		// The SHA-256 of each generic and Maven upload by URL, to download and compare once the timing is done.
		var sent sync.Map
		upload := func(url string) *http.Request {
			b := mib()
			sent.Store(url, sha256.Sum256(b))
			return perfReq("PUT", url, b, admin)
		}
		// One uploader per node CPU: the overhead of an upload, not the queue of 1 MiB hashes waiting for a CPU.
		// STASHYARD_PERF_UPLOADS (400) uploads of each kind, so that the p99 is not just the second-slowest.
		uploaders := envInt("STASHYARD_PERF_NODE_CPUS", 2)
		defer verifyUploads(t, &sent)
		runPathChecks(t, uploaders, max(envInt("STASHYARD_PERF_UPLOADS", 400)/uploaders, 1), []pathCheck{
			{"generic PUT, 1 MiB", ms(100), 201, func(i int) *http.Request {
				return upload(fmt.Sprintf("%s/generic/perf-up/up/%d.bin", base, i))
			}},
			{"npm publish, 1 MiB", ms(100), 201, func(i int) *http.Request {
				name := fmt.Sprintf("perf-up-%d", i)
				return perfReq("PUT", base+"/npm/perf-npm-up/"+name,
					[]byte(npmPublish(name, "1.0.0", mib(), map[string]string{"latest": "1.0.0"})), jsonCT, admin)
			}},
			{"Maven deploy, 1 MiB", ms(100), 201, func(i int) *http.Request {
				return upload(fmt.Sprintf("%s/maven/perf-mvn-up/org/perf/up/1.%d/up-1.%d.jar", base, i, i))
			}},
			{"OCI blob, 1 MiB", ms(100), 201, func(int) *http.Request {
				b := mib()
				h := sha256.Sum256(b)
				return perfReq("POST", base+"/v2/perf-oci/app/blobs/uploads/?digest=sha256:"+hex.EncodeToString(h[:]), b, admin)
			}},
			{"OCI manifest", ms(100), 201, func(i int) *http.Request {
				man := imageManifest(cfgDigest, len(cfg), map[string]int{layerDigest: len(layer)},
					map[string]any{"annotations": map[string]string{"run": strconv.Itoa(i)}})
				return perfReq("PUT", fmt.Sprintf("%s/v2/perf-oci/app/manifests/t%d", base, i), man,
					map[string]string{"Content-Type": ociManifest}, admin)
			}},
		})
	})

	t.Run("whole-repository listing", func(t *testing.T) {
		// api/storage?list&deep=1 of the repository root: every file of perf-big, in one statement of up to 100,001
		// files on 100,000 files, and in ten on 1M (the node's cap is 1,000,000, the largest allowed). Three in a row,
		// one client: the time grows with the files, so the bound is 2 s per 100,000 files or part of them. Past the
		// cap, the answer is 400, too many entries, within the same bound.
		const capEntries = 1_000_000
		bound := time.Duration(max((min(files, capEntries+1)+99_999)/100_000, 1)) * 2 * time.Second
		for range 3 {
			start := time.Now()
			resp, err := perfClient.Do(perfReq("GET", base+"/artifactory/api/storage/perf-big/?list&deep=1", nil, admin))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			took := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			if files > capEntries {
				if resp.StatusCode != http.StatusBadRequest || !bytes.Contains(raw, []byte("more than 1000000 entries")) {
					t.Fatalf("listing of perf-big, %d files: status %d, %.200s; want 400, too many entries", files, resp.StatusCode, raw)
				}
			} else {
				var body struct {
					Files []json.RawMessage `json:"files"`
				}
				err = json.Unmarshal(raw, &body)
				if resp.StatusCode != http.StatusOK || err != nil || len(body.Files) != files {
					t.Fatalf("listing of perf-big: status %d, %d files, %v; want 200 and %d files", resp.StatusCode, len(body.Files), err, files)
				}
			}
			t.Logf("whole-repository listing of %d files: %v", files, took.Round(time.Millisecond))
			if took > bound {
				t.Errorf("whole-repository listing of %d files took %v, over %v", files, took, bound)
			}
		}
	})

	t.Run("listings", func(t *testing.T) {
		runPathChecks(t, clients, rounds, []pathCheck{
			{"portal tree of a 1,000-file folder", ms(100), 200, func(i int) *http.Request {
				return perfReq("GET", base+"/api/v1/repositories/perf-big/tree?path="+folder(i), nil, admin)
			}},
			{"api/storage folder info, 1,000 files", ms(100), 200, func(i int) *http.Request {
				return perfReq("GET", base+"/artifactory/api/storage/perf-big/"+folder(i), nil, admin)
			}},
			{"api/storage ?list of a 1,000-file folder", ms(100), 200, func(i int) *http.Request {
				return perfReq("GET", base+"/artifactory/api/storage/perf-big/"+folder(i)+"?list&deep=1", nil, admin)
			}},
			{"api/storage file info", ms(100), 200, func(i int) *http.Request {
				d, n := file(i)
				return perfReq("GET", base+"/artifactory/api/storage/perf-big/"+d+"/"+n, nil, admin)
			}},
		})
	})

	t.Run("searches", func(t *testing.T) {
		runPathChecks(t, clients, rounds, []pathCheck{
			{"portal search", ms(300), 200, func(i int) *http.Request {
				d, n := file(i)
				return perfReq("GET", base+"/api/v1/search?q="+d+"/"+strings.TrimSuffix(n, ".bin"), nil, admin)
			}},
			{"api/search/artifact", ms(300), 200, func(i int) *http.Request {
				_, n := file(i)
				return perfReq("GET", base+"/artifactory/api/search/artifact?name="+n, nil, admin)
			}},
			{"api/search/prop", ms(300), 200, func(i int) *http.Request {
				d, n := file(i)
				return perfReq("GET", fmt.Sprintf("%s/artifactory/api/search/prop?build=b%s%s0", base, d[1:], n[1:4]), nil, admin)
			}},
			{"api/search/checksum (sha1)", ms(300), 200, func(i int) *http.Request {
				g := (i * 104729) % files
				return perfReq("GET", base+"/artifactory/api/search/checksum?sha1="+perfSHA1(g), nil, admin)
			}},
			{"api/search/gavc", ms(300), 200, func(i int) *http.Request {
				return perfReq("GET", fmt.Sprintf("%s/artifactory/api/search/gavc?g=org.perf&a=lib%04d", base, (i*31)%(mavenFiles/10)), nil, admin)
			}},
			// Broad name patterns, as jf rt download repo/dir/* sends: matching every path, they must not be planned
			// for the trigram index on paths, also once the statement is prepared and run many times on a connection
			// (PostgreSQL may then switch to a generic plan, made without the pattern). The quick search answers at
			// most artifactory.aql.maxResults files (10,000), as does AQL without .limit.
			{"AQL name * in a folder", ms(300), 200, func(i int) *http.Request {
				return perfReq("POST", base+"/artifactory/api/search/aql", []byte(`items.find({"repo":"perf-big","path":"`+
					folder(i)+`","name":{"$match":"*"}})`), textCT, admin)
			}},
			{"AQL name *.bin, .limit(1000)", ms(300), 200, func(int) *http.Request {
				return perfReq("POST", base+"/artifactory/api/search/aql",
					[]byte(`items.find({"repo":"perf-big","name":{"$match":"*.bin"}}).limit(1000)`), textCT, admin)
			}},
			{"api/search/artifact name=*.bin", ms(300), 200, func(int) *http.Request {
				return perfReq("GET", base+"/artifactory/api/search/artifact?name=*.bin&repos=perf-big", nil, admin)
			}},
			{"api/search/artifact name=*", ms(300), 200, func(int) *http.Request {
				return perfReq("GET", base+"/artifactory/api/search/artifact?name=*&repos=perf-big", nil, admin)
			}},
		})
	})

	t.Run("artifactory cache hits", func(t *testing.T) {
		runPathChecks(t, clients, rounds, []pathCheck{
			{"api/system/ping", ms(50), 200, func(int) *http.Request {
				return perfReq("GET", base+"/artifactory/api/system/ping", nil, admin)
			}},
			{"api/repositories", ms(50), 200, func(int) *http.Request {
				return perfReq("GET", base+"/artifactory/api/repositories", nil, admin)
			}},
			{"file GET", ms(50), 200, func(int) *http.Request {
				return perfReq("GET", base+"/artifactory/perf-up/small/file.bin", nil, admin)
			}},
			{"file HEAD", ms(50), 200, func(int) *http.Request {
				return perfReq("HEAD", base+"/artifactory/perf-up/small/file.bin", nil, admin)
			}},
		})
	})

	t.Run("hidden equals missing", func(t *testing.T) {
		d, n := file(1)
		for _, c := range []struct{ what, hidden, missing string }{
			{"file GET", "/artifactory/perf-big/" + d + "/" + n, "/artifactory/no-such-repo/" + d + "/" + n},
			{"file info", "/artifactory/api/storage/perf-big/" + d + "/" + n, "/artifactory/api/storage/no-such-repo/" + d + "/" + n},
			{"folder info", "/artifactory/api/storage/perf-big/" + d, "/artifactory/api/storage/no-such-repo/" + d},
			{"artifact search", "/artifactory/api/search/artifact?name=" + n + "&repos=perf-big",
				"/artifactory/api/search/artifact?name=" + n + "&repos=no-such-repo"},
		} {
			hidden, missing, diff := hiddenOrMissing(t, base+c.hidden, base+c.missing, nobody, max(clients*rounds, 1000))
			hm, mm := percentile(hidden, .5), percentile(missing, .5)
			t.Logf("%-16s hidden p50=%v p99=%v, missing p50=%v p99=%v, paired difference p50=%v", c.what, hm.Round(time.Microsecond),
				percentile(hidden, .99).Round(time.Microsecond), mm.Round(time.Microsecond), percentile(missing, .99).Round(time.Microsecond),
				diff.Round(time.Microsecond))
			// The noise bound: a twentieth of the answer, and at least 10µs. One more database round trip for the hidden
			// repository (an extra query) is several times that, even to a database on the same machine.
			if noise := max(10*time.Microsecond, min(hm, mm)/20); diff.Abs() > noise {
				t.Errorf("%s: a hidden repository answers %v slower than a missing one (median of paired differences), over %v",
					c.what, diff, noise)
			}
		}
	})
}

// seedPerf loads test/perf/seed.sql into the node's database.
func seedPerf(t *testing.T, dbURL string, files, mavenFiles int) {
	t.Helper()
	ctx := context.Background()
	sql, err := os.ReadFile("../../test/perf/seed.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	id := func(name string) string {
		var n int64
		if err := conn.QueryRow(ctx, "SELECT id FROM repositories WHERE name = $1", name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(n, 10)
	}
	text := strings.NewReplacer(":generic", id("perf-big"), ":maven_files", strconv.Itoa(mavenFiles), ":maven",
		id("perf-mvn"), ":files", strconv.Itoa(files)).Replace(string(sql))
	start := time.Now()
	if _, err := conn.Exec(ctx, text); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// As a repository that has held its files a while: vacuumed (the visibility map set, the trigram index's
	// pending entries merged) and analyzed. Otherwise autovacuum starts on the million new rows during the checks.
	// VACUUM runs outside a transaction, so on its own.
	for _, table := range []string{"blobs", "artifacts", "artifact_properties"} {
		if _, err := conn.Exec(ctx, "VACUUM (ANALYZE) "+table); err != nil {
			t.Fatalf("vacuum %s: %v", table, err)
		}
	}
	// And checkpointed: loading and vacuuming 1M rows writes gigabytes of WAL, and a checkpoint flushing it during
	// the checks stalls writes and reads for up to seconds. CHECKPOINT needs a superuser (or pg_checkpoint), as the
	// test database's user is in CI; elsewhere the checks run without it.
	if _, err := conn.Exec(ctx, "CHECKPOINT"); err != nil {
		t.Logf("checkpoint after seeding: %v", err)
	}
	t.Logf("seeded %d files in perf-big and %d in perf-mvn in %v", files, mavenFiles, time.Since(start).Round(time.Millisecond))
}

// perfSHA1 is the SHA-1 test/perf/seed.sql gives the blob of file g.
func perfSHA1(g int) string {
	return md5Hex([]byte("s"+strconv.Itoa(g))) + md5Hex([]byte("t" + strconv.Itoa(g)))[:8]
}

// pathCheck is one kind of request: its p99 bound, the status it must answer, and its i-th request.
type pathCheck struct {
	name  string
	limit time.Duration
	want  int
	req   func(i int) *http.Request
}

func perfReq(method, url string, body []byte, hdrs ...map[string]string) *http.Request {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		panic(err)
	}
	for _, h := range hdrs {
		for k, v := range h {
			req.Header.Set(k, v)
		}
	}
	return req
}

// perfDo sends req, reads the whole answer, and returns how long that took and the status.
func perfDo(req *http.Request) (time.Duration, int, error) {
	d, code, _, err := perfTimed(req)
	return d, code, err
}

// perfTimed is perfDo that also returns the answer's Server-Timing header: the node's phases (server.serverTiming).
func perfTimed(req *http.Request) (time.Duration, int, string, error) {
	t0 := time.Now()
	res, err := perfClient.Do(req)
	if err != nil {
		return time.Since(t0), 0, "", err
	}
	_, err = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return time.Since(t0), res.StatusCode, res.Header.Get("Server-Timing"), err
}

// slowSample is a sample over its check's bound, with the node's Server-Timing for it.
type slowSample struct {
	d      time.Duration
	timing string
}

// runPathChecks runs each check with clients concurrent clients making rounds requests each (the request is built
// before its clock starts), logs p50, p95 and p99, and fails a check whose p99 is over its bound or whose requests
// fail.
//
// With STASHYARD_PERF_TRACK set to a file, the bounds are tracked and not checked: each check's results are appended
// to the file as a JSON line instead (the nightly real-disk upload timings). Failed requests still fail.
func runPathChecks(t *testing.T, clients, rounds int, checks []pathCheck) {
	t.Helper()
	track := os.Getenv("STASHYARD_PERF_TRACK")
	for _, c := range checks {
		var next atomic.Int64
		var mu sync.Mutex
		var lat []time.Duration
		var slow []slowSample
		var failures atomic.Int64
		var wg sync.WaitGroup
		for range clients {
			wg.Go(func() {
				own := make([]time.Duration, 0, rounds)
				var ownSlow []slowSample
				for range rounds {
					req := c.req(int(next.Add(1)))
					d, code, timing, err := perfTimed(req)
					own = append(own, d)
					if d > c.limit || track != "" { // tracked: the slowest samples, over the bound or not
						ownSlow = append(ownSlow, slowSample{d, timing})
					}
					if (err != nil || code != c.want) && failures.Add(1) <= 3 {
						t.Errorf("%s: %s %s: %d %v, want %d", c.name, req.Method, req.URL, code, err, c.want)
					}
				}
				mu.Lock()
				lat = append(lat, own...)
				slow = append(slow, ownSlow...)
				mu.Unlock()
			})
		}
		wg.Wait()
		slices.Sort(lat)
		p99 := percentile(lat, .99)
		t.Logf("%-42s n=%d p50=%v p95=%v p99=%v max=%v (bound %v)", c.name, len(lat), percentile(lat, .5).Round(time.Microsecond),
			percentile(lat, .95).Round(time.Microsecond), p99.Round(time.Microsecond), lat[len(lat)-1].Round(time.Microsecond), c.limit)
		// Where the samples over the bound spent their time, by the node's account (server.serverTiming): the
		// client's time less the node's total is the network, the client and the queue for the node's CPUs.
		slices.SortFunc(slow, func(a, b slowSample) int { return cmp.Compare(b.d, a.d) })
		label := "over the bound"
		if track != "" {
			label = "slowest"
		}
		for _, s := range slow[:min(len(slow), 10)] {
			t.Logf("  %s: %v; node: %s", label, s.d.Round(time.Microsecond), s.timing)
		}
		if track != "" {
			perfTrack(t, track, c, lat, slow)
			continue
		}
		if p99 > c.limit {
			t.Errorf("%s: p99 %v over the %v bound", c.name, p99, c.limit)
		}
	}
}

// trackedCheck is one line of the STASHYARD_PERF_TRACK file: a check's percentiles in milliseconds and the node's
// phases (Server-Timing) for its ten slowest samples.
type trackedCheck struct {
	Check   string        `json:"check"`
	N       int           `json:"n"`
	BoundMS float64       `json:"bound_ms"`
	P50MS   float64       `json:"p50_ms"`
	P95MS   float64       `json:"p95_ms"`
	P99MS   float64       `json:"p99_ms"`
	MaxMS   float64       `json:"max_ms"`
	Slowest []trackedSlow `json:"slowest"`
}

type trackedSlow struct {
	MS     float64 `json:"ms"`
	Timing string  `json:"timing"`
}

// perfTrack appends c's results to the file path as one JSON line. lat is sorted; slow, slowest first.
func perfTrack(t *testing.T, path string, c pathCheck, lat []time.Duration, slow []slowSample) {
	t.Helper()
	msOf := func(d time.Duration) float64 { return float64(d.Microseconds()/10) / 100 }
	line := trackedCheck{Check: c.name, N: len(lat), BoundMS: msOf(c.limit), P50MS: msOf(percentile(lat, .5)),
		P95MS: msOf(percentile(lat, .95)), P99MS: msOf(percentile(lat, .99)), MaxMS: msOf(lat[len(lat)-1]),
		Slowest: []trackedSlow{}}
	for _, s := range slow[:min(len(slow), 10)] {
		line.Slowest = append(line.Slowest, trackedSlow{msOf(s.d), s.timing})
	}
	b, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // G302,G304: the test's own output file
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// verifyUploads downloads every upload in sent (URL to SHA-256) and fails on one whose bytes differ.
func verifyUploads(t *testing.T, sent *sync.Map) {
	t.Helper()
	n, bad := 0, 0
	sent.Range(func(k, v any) bool {
		n++
		url, want := k.(string), v.([sha256.Size]byte)
		res, err := perfClient.Do(perfReq("GET", url, nil, admin))
		if err != nil {
			t.Errorf("GET %s: %v", url, err)
			bad++
			return bad < 3
		}
		h := sha256.New()
		_, err = io.Copy(h, res.Body)
		_ = res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || !bytes.Equal(h.Sum(nil), want[:]) {
			t.Errorf("GET %s: %d %v, or its bytes differ from the upload's", url, res.StatusCode, err)
			bad++
		}
		return bad < 3
	})
	t.Logf("downloaded %d uploads and compared their SHA-256", n)
}

// hiddenOrMissing times n requests for a hidden path and n for a missing one, in pairs, and returns both sorted and
// the median of the pairwise differences (hidden minus missing). Each pair is back to back, with the order swapped
// every other pair, so that drift in the machine's speed and any first-request advantage cancel out.
// Both must answer with the same status: 404, or 200 with no results for a search.
func hiddenOrMissing(t *testing.T, hidden, missing string, hdr map[string]string, n int) (h, m []time.Duration, diff time.Duration) {
	t.Helper()
	get := func(u string) (time.Duration, int) {
		d, code, err := perfDo(perfReq("GET", u, nil, hdr))
		if err != nil || (code != http.StatusNotFound && code != http.StatusOK) {
			t.Fatalf("GET %s: %d %v", u, code, err)
		}
		return d, code
	}
	diffs := make([]time.Duration, 0, n)
	for i := range n {
		var dh, dm time.Duration
		var ch, cm int
		if i%2 == 0 {
			dh, ch = get(hidden)
			dm, cm = get(missing)
		} else {
			dm, cm = get(missing)
			dh, ch = get(hidden)
		}
		if ch != cm {
			t.Fatalf("a hidden repository answers %d, a missing one %d (%s, %s)", ch, cm, hidden, missing)
		}
		h, m, diffs = append(h, dh), append(m, dm), append(diffs, dh-dm)
	}
	slices.Sort(h)
	slices.Sort(m)
	slices.Sort(diffs)
	return h, m, percentile(diffs, .5)
}
