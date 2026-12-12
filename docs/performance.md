# Performance

Requirements §12 sets the phase 1 targets; this page says how they are measured. Everything runs against
in-process nodes (`internal/app`) backed by a real PostgreSQL and filesystem storage, so no compose stack is
needed, and the client and the node share one machine (and its CPUs).

| Target (§12) | Check | Threshold |
|---|---|---|
| p99 of a cache-hit metadata request < 50 ms | `TestPerfConcurrentPulls`, paced phase | p99 < `STASHYARD_PERF_P99_MS` (50) for image manifests and cached npm packuments |
| 100+ concurrent clients pulling images | `TestPerfConcurrentPulls`, both phases | 100 clients (`STASHYARD_PERF_CLIENTS`), no failed request |
| Blobs stream with constant memory; multi-GB chunked uploads work | `TestPerfLargeBlobMemory` | heap growth < `STASHYARD_PERF_MEM_MB` (64 MiB) during upload and download, digest verified |
| No large regressions (§13 layer 11) | `BenchmarkHotPaths` compared with the target branch | under 2x time per op and 1.5x allocations per op |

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

The performance tests skip unless `STASHYARD_PERF=1`, so `go test ./...` and the race-detector runs leave them
out. Do not run them with `-race`: it slows everything down several times.

## What is measured

**Concurrent pulls** (`TestPerfConcurrentPulls`). One node holds an image in a local Docker repository and has
already cached an npm packument and a file from a fake upstream. Each of 100 clients repeats a pull: the image
manifest, the packument and the 1 MiB layer, each a separate request on keep-alive connections.

- *Paced*: each client pulls 5 times a second (`STASHYARD_PERF_RATE`), 1,500 requests a second in all, for
  `STASHYARD_PERF_REQUESTS` pulls (default 50). The p99 of both metadata requests is gated at 50 ms.
- *Saturated*: the same clients pull back to back. This measures capacity (requests per second); latency there
  is queueing (100 clients divided by the throughput), so it is logged but not gated. Every request must succeed.

The log lists p50, p95, p99 and max per request kind, and the request rate.

**Large blobs** (`TestPerfLargeBlobMemory`). A blob of `STASHYARD_PERF_BLOB_MB` (512 MiB on PRs, 4 GiB nightly) is
generated while it is sent, never stored in the repository or held in memory. It goes to a Docker repository as
a resumable upload in two chunks (POST, PATCH, PATCH, PUT with the digest, as `docker push` does), is downloaded,
and its digest is checked. The node runs in the test process, so the test samples the Go heap (`HeapInuse`,
every 25 ms) during each transfer: growth over 64 MiB fails, which catches any code path that buffers a chunk or
a whole blob. In practice both transfers stay within a few MiB.

**Benchmarks** (`BenchmarkHotPaths`), with parallel clients on one node:

| Sub-benchmark | Path |
|---|---|
| `manifest` | image manifest by tag (local Docker repository) |
| `npm-packument-hit` | cached packument of a remote npm repository |
| `remote-file-hit-1MiB` | cached 1 MiB file of a remote generic repository |
| `blob-1MiB` | 1 MiB registry blob |
| `upload-1MiB` | 1 MiB generic upload to a new path |

## In CI

- **Pull requests** (`Performance smoke` in `ci.yml`, a few minutes): the load test with 20 pulls per client, the
  512 MiB blob test, then the benchmarks (`-count 5`, 0.5 s each) of the PR and of its target branch, run one
  after the other on the same runner. `test/perf/benchcmp` compares the medians and fails when a benchmark takes
  more than 2x the time per op or 1.5x the allocations per op. Both runs share the runner, so the comparison does
  not depend on which machine GitHub assigns, and no baseline file has to be kept up to date; the limits are wide
  because shared runners are noisy, so only large regressions fail. Allocation counts barely vary between runs,
  which makes them the sharper signal. A target branch without the benchmarks gives no baseline, and the
  comparison passes. The table is in the job summary.
- **Nightly** (`Performance, full run` in `nightly.yml`): 300 pulls per client, the 4 GiB blob, and the
  benchmarks with `-count 10` at 2 s each. Results are in the job summary and the `perf-results` artifact.
