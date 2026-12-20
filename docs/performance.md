---
title: "Performance"
description: "How Stashyard checks its performance targets with go test on real PostgreSQL: p99 metadata latency, 100 concurrent pulls on 2 CPUs, constant-memory streams."
---
# Performance

Requirements §12 sets the phase 1 targets; this page says how they are measured. Everything runs from
`go test` in `internal/app` against a real PostgreSQL and filesystem storage, so no compose stack is needed. The
load test runs its node as a separate process limited to 2 CPUs (`GOMAXPROCS=2`), the node size of §12 ("100+
concurrent clients pulling images per node with 2 vCPU / 4 GB RAM"); the clients run in the test process on the
machine's other CPUs. The portal budget runs in a browser, and the high-availability recovery targets on the
compose stacks of docs/ha.md (its CI jobs `ha`, `ha-failover`, `ha-upgrade` and `ha-twosite`).

| Target (§12) | Check | Threshold |
|---|---|---|
| p99 of a cache-hit metadata request < 50 ms | `TestPerfConcurrentPulls`, paced phase | p99 < `STASHYARD_PERF_P99_MS` (50) for image manifests and cached npm packuments |
| 100+ concurrent clients pulling images per node with 2 vCPU / 4 GB RAM | `TestPerfConcurrentPulls`, both phases, node with `GOMAXPROCS=2` (`STASHYARD_PERF_NODE_CPUS`) | 100 clients (`STASHYARD_PERF_CLIENTS`), no failed request, node peak RSS < 4 GiB; saturated metadata p99 < `STASHYARD_PERF_SATURATED_P99_MS` (100) |
| Blobs stream with constant memory; multi-GB chunked uploads work | `TestPerfLargeBlobMemory` | heap growth < `STASHYARD_PERF_MEM_MB` (64 MiB) during upload and download, digest verified |
| A cache hit for a blob streams at network speed with constant memory | `TestPerfCacheHitNetworkSpeed` | cache-hit download ≥ `STASHYARD_PERF_NET_PERCENT` (70) % of the machine's network speed, measured in the same test; heap growth < 64 MiB |
| Upload overhead for a file up to 1 MiB: p99 < 100 ms | `TestPerfServerPaths/uploads`, one uploader per node CPU, `STASHYARD_PERF_UPLOADS` (400) of each kind | p99 < 100 ms for a generic PUT, an npm publish, a Maven deploy, an OCI blob and an OCI manifest |
| Folder listing and storage info: p99 < 100 ms for a 1,000-file folder in a 1M-file repository | `TestPerfServerPaths/listings` | p99 < 100 ms for the portal tree, `api/storage` folder info, `api/storage?list&deep=1` and `api/storage` file info |
| Search: p99 < 300 ms on 1M artifacts | `TestPerfServerPaths/searches` | p99 < 300 ms for the portal search, the quick searches (artifact, property, checksum, GAVC), and AQL and the artifact search with names matching every file (`*`, `*.bin`) |
| Artifactory-compatible cache hits within the 50 ms p99 | `TestPerfServerPaths/artifactory_cache_hits` | p99 < 50 ms for `api/system/ping`, `api/repositories`, and a file GET and HEAD |
| A hidden repository answers like a missing one, in the same time (ADR 0020) | `TestPerfServerPaths/hidden_equals_missing` | same status; median of paired differences ≤ max(10 µs, a twentieth of the faster median) |
| No large regressions (§13 layer 11) | `BenchmarkHotPaths` compared with the target branch | under 2x time per op and 1.5x allocations per op |
| Portal pages show their content fast, also on a phone | `test/perf/portal.sh` ([Portal](#portal)), 20 cold loads of each page; on pull requests and pushes to main interleaved with main's on the same runner | pull requests and pushes: the median of three runs' p95 times at most 15% + 10 ms slower than main's (blocking time 15% + 50 ms), bytes within their bounds; nightly, the median of three runs' p95 within its bound in `web/perf/budget.json`: content visible and LCP 150–250 ms, blocking time 50 ms, script 140,000 B and style sheets 8,000 B transferred; nightly on a throttled phone, LCP ≤ 2.5 s and blocking time ≤ 200 ms |
| A node killed behind the load balancer: < 1% of requests fail, back to normal within 5 s | `TestNodeKilledUnderLoad`, CI job `ha` ([HA recovery targets](ha.md#recovery-targets)) | failed share < 1% of the requests in flight at the kill or begun after it (at least 500 of them); every request ending more than 5 s after the kill succeeds in under a second |
| Database failover: writes resume within 30 s of the promotion; reads keep working while the old primary is fenced | `TestDatabaseFailover`, CI job `ha-failover` (fence and crash) | first successful write ≤ 30 s after the promotion; with a fence, no failed read |
| Rolling upgrade: no failed request | `TestRollingUpgrade`, CI job `ha-upgrade` | 0 failed requests |
| Two sites: an upload appears at the other site within the replication lag bound | `TestTwoSiteReplicationLag`, CI job `ha-twosite` | p99 of 100 uploads ≤ 4 × `replication.peerTimeout` + `replication.pullInterval` (20.2 s in the test stack), none missing |

## Running

```sh
make perf                      # load and memory tests (starts a PostgreSQL on 127.0.0.1:55432)
make perf PERF_BLOB_MB=4096    # with the nightly 4 GiB blob
make bench                     # the benchmarks
```

Or by hand, against any PostgreSQL the tests may create databases on:

```sh
export STASHYARD_TEST_DATABASE_URL='postgres://stashyard:stashyard@127.0.0.1:55432/stashyard?sslmode=disable'
STASHYARD_PERF=1 go test -count=1 -run '^TestPerf' -v ./internal/app/
go test -run '^$' -bench BenchmarkHotPaths -count 5 ./internal/app/ > new.txt
go run ./test/perf/benchcmp old.txt new.txt
```

The portal's budget needs the node with the portal built in, and Docker for its PostgreSQL:

```sh
make perf-portal                                   # make build, then test/perf/portal.sh
PORTAL_PERF_PROFILE=throttled test/perf/portal.sh  # the nightly phone profile
PORTAL_PERF_REPEAT=3 test/perf/portal.sh           # as nightly: the bounds on the median of three runs' p95
PORTAL_PERF_REPEAT=3 PORTAL_PERF_BASE_BIN=main/bin/stashyard test/perf/portal.sh  # as CI: medians compared
PORTAL_PERF_BASE_BIN=main/bin/stashyard test/perf/portal.sh  # compared with another build, as pull requests are
```

Playwright runs from `web/` (`npx playwright`); where Node is not installed, `PLAYWRIGHT` names another command,
such as Playwright's image with `docker run --network host --ipc host -v "$PWD:/src" -w /src/web`.

To measure as CI does, with PostgreSQL's data and the node's blobs on a RAM disk ([In CI](#in-ci)), start
PostgreSQL with `PERF_PG_TMPFS=1 test/perf/postgres.sh` and point `TMPDIR` at a tmpfs (`/dev/shm`, or `/tmp` where
it is one).

The performance tests skip unless `STASHYARD_PERF=1`, so `go test ./...` and the race-detector runs leave them
out. Do not run them with `-race`: it slows everything down several times.

## What is measured

**Concurrent pulls** (`TestPerfConcurrentPulls`). The test starts a node in a child process (the test binary
re-run as `TestPerfNodeProcess`) with `GOMAXPROCS=2` and a pool of 32 database connections, the default. The node
holds an image in a local Docker repository and has
already cached an npm packument and a file from a fake upstream. Each of 100 clients repeats a pull: the image
manifest, the packument and the 1 MiB layer, each a separate request on keep-alive connections.

- *Paced*: each client pulls 5 times a second (`STASHYARD_PERF_RATE`), 1,500 requests a second in all, for
  `STASHYARD_PERF_REQUESTS` pulls (default 50). The p99 of both metadata requests is gated at 50 ms.
- *Saturated*: the same clients pull back to back, so 100 requests are always in flight. This measures capacity
  (requests per second). The p99 of both metadata requests is gated at `STASHYARD_PERF_SATURATED_P99_MS`, 100 ms
  by default and in CI, so a contention regression that only shows under full load fails.

Every request must succeed in both phases, and the node's peak RSS (`VmHWM`, Linux) must stay under 4 GiB. The
log lists p50, p95, p99 and max per request kind, the request rate and the node's peak RSS.

Why 100 ms for the saturated phase, and not the 50 ms of the paced one: with 100 requests always in flight,
latency is mostly queueing, and by Little's law the mean is 100 divided by the throughput. A 2-CPU node serves
about 8,500 requests a second on a developer machine, so the mean is about 12 ms (measured p50 10 ms). The p99 adds
the tail of that queue, GC pauses and the database, and varied from 20 to 53 ms over ten local runs, with the
same results under a 4-CPU quota like a GitHub runner's. A 50 ms gate would fail some runs with no change in the
code. 100 ms is about twice the worst run, headroom for slower shared runners. The gate catches regressions that
stretch the tail: requests waiting on a lock, an exhausted connection pool, long GC pauses. It does not catch
every throughput loss. Putting back the per-download `UPDATE` of one hot row, which batched download counters
replaced, cut throughput to about 2,900 requests a second, raised p50 from 10 to about 30 ms, and left p99 at
50–60 ms, inside the bound. `BenchmarkHotPaths` is what fails on that change (manifest 8 µs to 560 µs per op,
70x), so the two checks together cover both kinds of regression.

**Large blobs** (`TestPerfLargeBlobMemory`). A blob of `STASHYARD_PERF_BLOB_MB` (512 MiB on PRs, 4 GiB nightly) is
generated while it is sent, never stored in the repository or held in memory. It goes to a Docker repository as
a resumable upload in two chunks (POST, PATCH, PATCH, PUT with the digest, as `docker push` does), is downloaded,
and its digest is checked. The node runs in the test process, so the test samples the Go heap (`HeapInuse`,
every 25 ms) during each transfer: growth over 64 MiB fails, which catches any code path that buffers a chunk or
a whole blob. In practice both transfers stay within a few MiB.

**Cache hits at network speed** (`TestPerfCacheHitNetworkSpeed`). A remote generic repository caches a
`STASHYARD_PERF_NET_MB` file (512 MiB) from an upstream that generates it, then the test downloads it from the
cache. "Network speed" depends on the machine, so the test measures it on the spot: net/http's file server sends a
file of the same size from the same filesystem over the same loopback. Each side is measured five times,
interleaved, and its median run counts. The cache hit must reach `STASHYARD_PERF_NET_PERCENT` (70) percent of the
file server's rate, its bytes must match the first (uncached) download, and the node's heap may not grow by more
than 64 MiB while it streams. Locally the median cache hit reaches 81–87% of the file server (about 1.7 of
2 GiB/s), with or without a 2-CPU quota (eight runs). Copying the body in 4 KiB writes with a flush after each,
for comparison, drops it to 47–52%, which fails (five runs out of five).

**Server paths** (`TestPerfServerPaths`). A node limited to 2 CPUs, as for the load test, with the
Artifactory-compatible API on, gets a generic repository of `STASHYARD_PERF_FILES` files (100,000 on PRs, 1,000,000
nightly) in folders of 1,000, and a Maven repository with a tenth as many (at most 100,000). They are loaded straight into the
database from the SQL fixture `test/perf/seed.sql` (`generate_series`, with blobs, checksums and a property on
every tenth file), then vacuumed, analyzed and checkpointed, as a repository that has held its files a while is:
100,000 files take about 5 s, 1M 80–90 s. `STASHYARD_PERF_PATH_CLIENTS` (8) clients then send
`STASHYARD_PERF_PATH_REQUESTS` (25 on PRs, 50 nightly) requests each per check, measured as in the load test, and
each check's p99 must stay under its bound. Uploads use one client per node CPU instead, `STASHYARD_PERF_UPLOADS`
(400) of each kind in all: with more clients they queue for the CPU and measure the queue, not the server's
overhead. The node runs with `server.serverTiming` on, and for each sample over its bound (the ten slowest) the
test logs the node's phases: on a real disk an upload's time is its syncs, the file's `fsync`, the directory's
`dirsync` once it is in place (inside the transaction, so also counted in `db-work`) and PostgreSQL's commit, not
its CPU (reading and hashing 1 MiB takes 2–6 ms). In CI the uploads are therefore measured on a RAM disk
([In CI](#in-ci)), and on the runner's real disk nightly without a bound
([Uploads on a real disk](#uploads-on-a-real-disk)). The uploaded generic and Maven files are then downloaded and
compared with what was sent (SHA-256), outside the timing. An
upload's temporary object is not made durable under its temporary name (`storage.Temporary`): it is moved into
place, and that move is synced, so each upload syncs a directory once, not twice. The searches include names matching every file (`*`, `*.bin`, as `jf rt download repo/dir/*` sends),
each run hundreds of times on the node's few database connections: past five runs of a prepared statement,
PostgreSQL may switch to a generic plan made without the pattern, and for a name criterion that was the trigram
index on paths, which reads every path (3 s per query at 1M). AQL and the quick searches therefore plan each
statement for its arguments (`plan_cache_mode = force_custom_plan`, in their read-only transaction only), and
migration 0025 adds statistics on a file's name, without which PostgreSQL takes `*.bin` to match a small share of
the files and sorts all of them for one page. A full quick search answers 10,000 files: it reads them in one
statement (not one per 1,000), only their ID, repository and path unless `X-Result-Detail: info` asks for more (so
PostgreSQL leaves the join to blobs out), and keeps the rows it read rather than copying each; folder info leaves
out each file's checksums and properties, which it does not show, and `?list` reads properties only for
`mdTimestamps`. On a machine where PostgreSQL, the node and the clients share 2 CPUs, as on a CI runner, these
took the 10,000-file quick search from 180 to 33 ms at the median (p99 229 to 56–66 ms) and folder info from 20 to
9 ms; `?list` went from 19 to 16 ms, the rest being its answer, a SHA-1 and SHA-256 for each of 1,000 files. A deep listing, and a flat listing or folder info for a caller who
can read only some paths, reads at most 100,001 files in one statement (the default
`artifactory.listing.maxEntries` and one more), so a cap raised up to 1,000,000 reads in pages rather than in one
long statement: each statement has its own 10 s timeout, and the whole listing `artifactory.listing.timeout` (30 s).
Each page reads its own snapshot, so a file moved during the listing can be left out or show under both its old and
new path; no path is listed twice. A flat listing or folder info for a caller who can read the whole repository
still groups every file under the folder in one statement. The node runs with the cap at 1,000,000, and
`?list&deep=1` of the whole repository (three in a row, one client, under 2 s per 100,000 files) took 0.18–0.23 s
for 100,000 files and 3.1–3.7 s for 1M, ten statements. The hidden-repository check times at least 1,000 pairs
of requests as a user with no grants, one for a repository that exists and one for a name that does not, back to
back and in alternating order, and compares the median of the pairwise differences: locally it is 0–2 µs, also
with every CPU of the machine busy, while one extra database query for the hidden repository adds 27–78 µs and
fails the check. The native `/api/v1` is not compared there: it answers 403 for a repository that exists, by design.

Measured locally (32-CPU machine, node limited to 2 CPUs, PostgreSQL on the same machine), p99 in milliseconds
except where marked:

| Check | Bound | 100,000 files | 1M files |
|---|---|---|---|
| generic PUT, 1 MiB | 100 | 19.1 | 35.1 |
| npm publish, 1 MiB | 100 | 33.0 | 57.1 |
| Maven deploy, 1 MiB | 100 | 28.3 | 36.6 |
| OCI blob, 1 MiB | 100 | 10.6 | 13.5 |
| OCI manifest | 100 | 39.8 | 35.6 |
| portal tree (`/api/v1/.../tree`) of a 1,000-file folder | 100 | 6.8 | 6.8 |
| `api/storage` folder info, 1,000 files | 100 | 6.7 | 6.3 |
| `api/storage?list&deep=1` of a 1,000-file folder | 100 | 12.4 | 14.0 |
| `api/storage` file info | 100 | 0.67 | 0.63 |
| `api/storage?list&deep=1` of the whole repository, slowest of three | 2,000 per 100,000 files | 228 | 3,726 |
| portal search (`/api/v1/search`) | 300 | 4.8 | 13.7 |
| `api/search/artifact` by name | 300 | 8.0 | 25.6 |
| `api/search/prop` | 300 | 4.7 | 3.9 |
| `api/search/checksum` (SHA-1) | 300 | 4.3 | 4.1 |
| `api/search/gavc` | 300 | 4.2 | 4.5 |
| AQL, name `*` in a folder | 300 | 16.8 | 16.3 |
| AQL, name `*.bin` everywhere, `.limit(1000)` | 300 | 12.6 | 12.8 |
| `api/search/artifact?name=*.bin` (10,000 results) | 300 | 36.6 | 36.8 |
| `api/search/artifact?name=*` (10,000 results) | 300 | 37.0 | 38.8 |
| `api/system/ping` | 50 | 0.10 | 0.34 |
| `api/repositories` | 50 | 0.26 | 0.28 |
| `/artifactory/<repo>/<path>` GET | 50 | 0.59 | 0.88 |
| `/artifactory/<repo>/<path>` HEAD | 50 | 0.30 | 0.29 |
| hidden vs missing, file GET: median of paired differences | ≤ max(0.01, p50/20) | 0 µs | 0 µs |
| hidden vs missing, file info: median of paired differences | ≤ max(0.01, p50/20) | 0 µs | 0 µs |
| hidden vs missing, folder info: median of paired differences | ≤ max(0.01, p50/20) | 0 µs | 0 µs |
| hidden vs missing, artifact search: median of paired differences | ≤ max(0.01, p50/20) | 0 µs | 0 µs |

**Benchmarks** (`BenchmarkHotPaths`), with parallel clients on one node:

| Sub-benchmark | Path |
|---|---|
| `manifest` | image manifest by tag (local Docker repository) |
| `npm-packument-hit` | cached packument of a remote npm repository |
| `remote-file-hit-1MiB` | cached 1 MiB file of a remote generic repository |
| `blob-1MiB` | 1 MiB registry blob |
| `upload-1MiB` | 1 MiB generic upload to a new path |
| `api-key-auth` | `GET /api/v1/auth/me` with an API key: resolving the key and recording its use |

`BenchmarkKeyUseObserve` (`go test -run '^$' -bench KeyUseObserve ./internal/auth/`) measures what recording key
use adds in memory to each request authenticated by a key, and reports the share of calls that write
(`writes/op`, near 0 once a key is recorded).

## Portal

The portal's budget (`test/perf/portal.sh`, `web/perf/portal.perf.ts`) loads its main pages in Playwright's
Chromium against a node on the server paths' fixture (`test/perf/seed.sql`, 100,000 files in folders of 1,000):

| Page | Path | Content visible when |
|---|---|---|
| sign-in | `/ui/login`, signed out | the Sign in button shows |
| repositories | `/ui/repositories` | the fixture's repository is listed |
| tree | a 1,000-file folder | its last file shows: all 1,000 rows are rendered |
| artifact | a file's details | its digest shows |
| search | `f0500`, a substring of 100 paths | a result shows |

There is no builds page in the portal, so none is measured. Each page is loaded once to warm up, then 20 times
(`PORTAL_PERF_RUNS`), each in a new browser context, so nothing is cached and every load fetches the portal's script
and style sheets and calls the API, as a first visit does. For each load:

- **Content visible**: the time from navigation to the first frame in which the page's content (above) is in the
  DOM, checked in the page on every animation frame. It includes the API calls the page waits for, which LCP may
  not (a 1,000-row table paints its first rows before its last).
- **LCP**: Largest Contentful Paint, from the browser's own `largest-contentful-paint` entries.
- **Blocking time** (TBT): until content is visible, the part over 50 ms of each long task, summed.
- **Script and style bytes**: what the page's `.js` and `.css` files transferred, compressed as served.

The p95 of each is taken by nearest rank (the 19th of 20), and checked as the two gates below say. Every
page is measured even when one fails, and the measurements go to `web/perf-results/portal.json` (each load's
values too), a `portal p95` line per page in the log, and a Markdown table in `web/perf-results/portal-summary.md`.

**Two gates.** A GitHub runner's speed varies by 20–40% from one job to the next: on a slow runner main itself
measured 294 ms for the tree against its bound of 250, with no change to it. So the bounds on time are enforced
where they cannot be confused with the runner, and pull requests are compared with main on the same runner:

- **Pull requests and pushes to main** (`Portal performance` in `ci.yml`). The job also builds the target branch
  (the merge commit's first parent; on a push, the commit before) and runs it beside the change
  (`PORTAL_PERF_BASE_BIN`): a second node on its own database in the same PostgreSQL, on the same RAM disk, seeded
  with the target's own `test/perf/seed.sql` and measured with its own `web/perf/pages.json`
  (`PORTAL_PERF_BASE_DIR`), so a change to the schema, a page or its marker is measured on each side as that side
  has it. Each page's loads alternate between the two builds in alternating order (main, change, change, main,
  ...), after a warm-up load of each, so whatever slows the runner for a while slows both alike and neither always
  loads first. The whole measurement runs three times on the same two nodes (`PORTAL_PERF_REPEAT=3`); the first two
  runs only report, and the last compares the median of the three p95 values of the change with the median of
  main's, per page and metric (`compareRuns` in `web/perf/compare.ts`); bytes are checked on the largest of the three
  runs, so they are held to every run. Compared on a single run, noise alone failed
  two pushes to main that their pull requests had passed on the same code (artifact LCP 360 ms against 304); a real
  slowdown shows in every run, and so in the median. Then (`web/perf/compare.ts`, on the medians):
  - content visible and LCP fail only when the change's p95 is more than 15% plus 10 ms slower than main's (the
    10 ms keep a page that takes 5 ms from failing on noise);
  - blocking time fails only when it is more than 15% plus 50 ms over main's. It counts only the part of each long
    task beyond 50 ms, so one task more or less moves it between 0 and tens of ms: on a change that did not touch
    the portal, two pages measured 27 and 20 ms against main's 8 and 6, which a 10 ms slack failed. 50 ms is one
    long task's worth, the threshold blocking time itself uses. Its nightly bound (50 ms on desktop) is unchanged;
  - bytes fail over their bound in `budget.json`, as they depend on the build alone;
  - the time bounds in `budget.json` are shown in the job summary, and do not fail this gate;
  - a page only the change has is measured on it alone: its times are shown as "new, no baseline", its bytes
    checked against their bound. A page only main has is listed as removed.
- **Nightly** (`Portal performance (desktop and mobile)` in `nightly.yml`). Every page's p95, times and bytes,
  must be within its bound in `budget.json`, on both profiles. This is what catches a slow drift over many changes
  that each stay within the margin. The measurement runs three times on the same node (`PORTAL_PERF_REPEAT=3`),
  and the bounds are checked on the median of the three p95 values, per page and metric
  (`combineRuns` in `web/perf/compare.ts`; bytes on the largest of the three): one run on a slow stretch of the
  runner no longer fails the job, two do.
  The first two runs only report (their results and summaries are kept as `portal-<profile>-run1` and `-run2`);
  the third writes the summary, with the medians, and fails. Checked on a single run, a slow runner had failed
  the job with no change to the portal.

  **Calibrated to the runner's CPU.** A GitHub shared runner can be slower than the one the bounds were set on, and
  then every round is slow, so the median alone does not help. So the run starts with a fixed CPU benchmark in the
  same Chromium (`cpuScore` in `web/perf/portal.perf.ts`: sorting 200,000 numbers and a JSON round trip, the best of
  seven timed runs after a warm-up, as runs per second; locally its score varied by under 2% between runs). Its
  score is compared with the reference score in `budget.json` (`cpu.reference`, a normal `ubuntu-latest`
  runner's), and the time bounds of the profile (content visible, LCP, blocking time) are multiplied by
  reference / score, rounded up to a whole ms (`calibrate` and `scaleBounds` in `web/perf/compare.ts`):
  - never below 1: a faster runner keeps the bounds as they are;
  - at most 1.5: a runner that would need more fails the job as **runner too slow**, before measuring, rather than
    passing on bounds loosened further;
  - bytes are never scaled.

  The benchmark runs once per profile (`test/perf/portal.sh` removes the profile's
  `perf-results/portal-<profile>-cpu.json`, where the first run keeps the score for the others), and the log shows the score, reference and factor (`portal cpu score`), each
  page's `portal p95` line the scaled bounds, and the job summary the factor when it is over 1. Without a reference
  (`null`) the bounds are not scaled. On pull requests the score is logged only, as the times are compared with
  main's on the same runner. A reference that is not `null` must be a number over 0, or the run fails. When the
  runner is too slow, the job summary says so.

The bounds' values in `budget.json` are unchanged.

Measured on a developer machine: main against main passed, each page's p95 within 9% of the other. With every API
response of the change's node delayed by 10 ms (`PORTAL_PERF_INJECT_DELAY_MS`, for this check only), the pages'
content showed 27–56% later and all five pages failed; an earlier run with the same delay, before loads alternated
order, failed four of five, the fifth (search, 23% slower on a 90 ms page) inside 15% plus 10 ms. With 30 ms
(60–100% slower) all five failed, while every value stayed within its bound: the bounds alone would have passed it.
With the change's node on the build from before the portal's files were gzipped, every page failed on its bytes
(script 433,596, style sheets 26,743). A page list on main without one of the change's pages, and with one the
change has dropped, measured the first as new with no baseline and listed the second as removed.

**Profiles.** `desktop` (the default, gated on pull requests) is a 1280×800 window with no throttling. `throttled`
(nightly) is Lighthouse's mobile profile: the CPU 4x slower and a slow 4G network (150 ms round trip,
1.6 Mbit/s down, 750 kbit/s up). A first visit then spends most of its time downloading the script.

**Bounds.** They come from measurements, three desktop runs and two throttled ones of 20 loads per page, on a
developer machine with the node, PostgreSQL and the browser limited to 4 CPUs, as on a GitHub runner, the data
on a RAM disk as in CI. Between runs each page's p95 varied by at most 8 ms. On desktop, content visible and LCP
are bounded at twice the worst p95, rounded up to 50 ms, headroom for a runner's slower CPUs (as for the load
test's saturated phase):

| Page | Content visible, p95 of each run (ms) | Bound | LCP, p95 of each run (ms) | Bound |
|---|---|---|---|---|
| sign-in | 57, 58, 54 | 150 | 64, 64, 60 | 150 |
| repositories | 69, 75, 77 | 200 | 84, 92, 84 | 200 |
| tree | 107, 107, 111 | 250 | 108, 112, 112 | 250 |
| artifact | 76, 73, 75 | 200 | 84, 88, 84 | 200 |
| search | 80, 87, 82 | 200 | 88, 88, 88 | 200 |

No page had a long task on desktop (blocking time 0), and at most 47 ms with the CPU 4x slower, so the desktop
bound of 50 ms holds on a runner up to that much slower and fails when rendering starts blocking the page. The
portal's script transfers 125,879 bytes and its style sheets 6,383 (gzip); their bounds, 140,000 and 8,000 bytes,
leave 11 % and 1.6 KB to grow before a change has to say why it needs more. That is under the ~170 KB of
compressed script often given as the budget for a page to be interactive within 5 s on a mid-range phone.

On the throttled profile the bounds are the published targets, not derived from these measurements: LCP within
2.5 s (Core Web Vitals, "good") and blocking time within 200 ms (Lighthouse, "good" on mobile). Measured: LCP p95
1,244–1,488 ms, blocking time at most 47 ms; content visible 1.24–1.59 s, and 2.32 s for the 1,000-row tree, which
is reported but not bounded. Before the node compressed the portal's files the script transferred 433,596 bytes,
and LCP was 2.8–3.0 s on this profile: over the target. The node now sends the script and style sheets gzipped
(made once at startup, `internal/portal`) to every client that accepts gzip.

**The tree page** was the slowest, its p95 at 251 ms against its bound of 250 in the nightly run of 19 December
2026. A trace of its 1,000-row folder showed three costs, each fixed where it arose:

- `relative()` (`web/src/format.ts`) built a new `Intl.RelativeTimeFormat` for every date, a thousand per folder:
  the most expensive script function on the page. It now builds one and keeps it.
- The folder listing was asked for only after the repository had answered. `RepositoryPage` now asks for both at
  once (`useTree` in `web/src/pages/Browse.tsx`).
- The thousand rows rendered in one long task, and the heading and sidebar were painted only with them (LCP after
  content visible). They now render as a React transition (`useAsync`'s `transition`), in slices with paints in
  between; DataTable also works out each column's class once rather than once per cell.

Measured on the developer machine, main against the change interleaved (the tree page, p95 of 25 loads, with
Chromium's CPU slowed 2x to stand in for a runner's): content visible 189 to 167 ms (median 172 to 143), LCP 200 to
128 ms; with the CPU 3x slower, content visible 283 to 223 ms, LCP 272 to 180 ms and blocking time 21 to 3 ms.
`test/perf/portal.sh` against main on the same machine, unthrottled (median of three runs' p95): content visible
111 to 104 ms and LCP 120 to 80 ms; limited to 4 CPUs, 112 to 110 ms and 116 to 108 ms. No other page changed beyond
noise. The bounds are unchanged.

**A page that fails** fails the job: look at the job summary's table, the page's `portal p95` lines and its loads
in `portal.json` (the `portal-perf` artifact in CI; main's under `main`). A regression is fixed; a bound is not raised to pass. A change that makes a page
heavier on purpose (a new dependency, more on the page) measures again as above, and changes the bound with the
numbers and the reason in the same pull request.

## In CI

What the bounds measure in CI is Stashyard's own work, its server overhead: PostgreSQL's data directory
(`PERF_PG_TMPFS=1 test/perf/postgres.sh`) and the directory where the tests' nodes keep their blobs (`TMPDIR`) are
on a RAM disk (tmpfs). Nothing is turned off: PostgreSQL keeps `fsync` on and Stashyard still syncs each upload's
file and directory, but on tmpfs a sync costs no disk time. On the shared runners' disks the same syncs took up to
240 ms (an upload's `fsync`), 180 ms (`dirsync`) and 255 ms (PostgreSQL's WAL at commit) in single samples, and
varied by that much between runs with no change in the code, so a bound on them would measure the runner. The
bounds and percentiles are the same as on a developer's machine. They still catch a slower upload path: with a
150 ms sleep added to the filesystem store's upload, every upload check failed (p99 159–333 ms against 100 ms),
and without it the p99s on tmpfs were 3–15 ms. That data reaches the disk and survives a crash is not what these
tests check: the HA tests do, on the runner's disk as before (`test/ha`: a node killed mid-upload and
mid-download, PostgreSQL restarted cleanly or after a crash, and a database failover, each checking the content
afterwards).

- **Pull requests** (`Performance smoke` in `ci.yml`, a few minutes): the load test with 20 pulls per client, the
  512 MiB blob test, the cache-hit network speed test, the server paths on 100,000 files, then the benchmarks
  (`-count 5`, 0.5 s each) of the PR and of its target branch, run one after the other on the same runner. `test/perf/benchcmp` compares the medians and fails when a benchmark takes
  more than 2x the time per op or 1.5x the allocations per op. Both runs share the runner, so the comparison does
  not depend on which machine GitHub assigns, and no baseline file has to be kept up to date; the limits are wide
  because shared runners are noisy, so only large regressions fail. Allocation counts barely vary between runs,
  which makes them the sharper signal, and they are compared only when both runs report them. The base run is
  skipped only when the target branch has no `BenchmarkHotPaths` (`git grep`); then there is no baseline and the
  comparison passes. Otherwise a failed base run fails the job, and `benchcmp` rejects a base file that has
  output but no benchmark results. The table is in the job summary.
- **Nightly** (`Performance, full run` in `nightly.yml`): 300 pulls per client, the 4 GiB blob, the server paths
  on 1M files with 50 requests per client, and the benchmarks with `-count 10` at 2 s each. Results are in the job
  summary and the `perf-results` artifact. PostgreSQL's data and the server paths' node are on a RAM disk, as on
  pull requests; the load and large-blob tests keep their blobs on the runner's disk.
- **Nightly, real disk** (`Upload timings on a real disk (tracked)` in `nightly.yml`): see below.
- **Portal** (`Portal performance` in `ci.yml`, about half an hour): the [portal's budget](#portal) on the desktop
  profile, compared with the target branch built and measured on the same runner (on a push to main, the commit
  before), three times: the medians of the times against the target's, bytes against their bounds,
  for pull requests that change portal or API code (`web/`, `internal/portal/`, `internal/api/`, `api/`), the
  queries and schema behind its pages (`internal/artifact/`, `internal/db/` with its migrations), the `Makefile`
  that builds it, or the script and its fixture (`scripts/ci-changes.sh`), and on every push to main. PostgreSQL and the node's blobs are
  on a RAM disk; Playwright runs in its own image, as the browser tests do. The comparison table is in the job
  summary and the measurements in the `portal-perf` artifact. Nightly (`Portal performance (desktop and mobile)`
  in `nightly.yml`) runs it for every change, on both profiles, three times each, with every bound enforced on the
  median of the three p95 values, times included, so a slower query outside those paths, or a slow drift, shows
  within a day.

### Uploads on a real disk

Every night the upload checks of `TestPerfServerPaths` (400 of each kind, one uploader per node CPU) run with
PostgreSQL and the node's blobs on the runner's disk, so each upload pays for its syncs. They are tracked, not
gated: `STASHYARD_PERF_TRACK` makes the test write each check's results to a file instead of failing on its bound.
The job still fails when an upload fails or its downloaded bytes differ from what was sent, and a failed nightly
job opens or updates the "Nightly CI run failed" issue.

The job summary has this run's p50, p95, p99 and max per check (the 100 ms bound is shown for scale only), the p99
of the last 14 runs, and the node's phases for the five slowest samples of each check. The `perf-disk-results`
artifact holds the log and the results (`uploads.jsonl`: one JSON line per check, with the ten slowest samples'
`Server-Timing`). `perf-disk-history` holds `history.jsonl`, one line per run (date, commit, run ID and each check's
percentiles), carried forward from the latest earlier nightly run that has one and capped at 400 runs. Locally:
`test/perf/disk-report.sh uploads.jsonl history.jsonl` prints the same summary.

Reading the trend: single runs vary a lot, because the runner's disk is shared, so look at the p99 over a week or
more, and at p50, which varies much less. A step up that persists from one commit onwards, in p50 as well as p99,
points at that commit; check the slowest samples' phases. If `body` or `db-work` grew (without `dirsync`, which
`db-work` contains), the change is in Stashyard's work and should also show in Performance smoke on the RAM disk. If
`fsync`, `dirsync` or `db-commit` grew, the time is the disk's: either more syncs per upload (count the phases,
`desc="2x"` means a phase ran twice) or a slower runner disk, which shows in every check at once and does not
follow a commit.
