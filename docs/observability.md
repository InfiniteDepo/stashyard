---
title: "Observability"
description: "Stashyard monitoring: Prometheus metrics, health and readiness endpoints, structured JSON logs, OpenTelemetry traces and a ready-made Grafana dashboard."
---
# Observability

Each Stashyard node exposes Prometheus metrics, health endpoints and structured logs, and can send OpenTelemetry
traces. An example Grafana dashboard is in [`deploy/grafana/stashyard-dashboard.json`](https://github.com/InfiniteDepo/stashyard/blob/main/deploy/grafana/stashyard-dashboard.json).

## Health endpoints

| Endpoint   | Use              | Answers                                                                              |
|------------|------------------|--------------------------------------------------------------------------------------|
| `/healthz` | liveness probe   | 200 while the process serves HTTP. It never checks dependencies.                     |
| `/readyz`  | readiness probe  | 200 when the database and the object store are reachable; 503 otherwise, and while the node drains on shutdown. |

Both are unauthenticated and return JSON (`{"status":"ok", ...}`).

## Logs

Logs are structured JSON on standard error by default, one object per line (`STASHYARD_LOG_FORMAT=text` for
development). Every line carries the node ID; request and job lines carry the repository, path, job kind and
error where they apply. Set the level with `STASHYARD_LOG_LEVEL` (`debug`, `info`, `warn`, `error`).

Error responses never carry internal details such as database errors, file paths, storage or upstream addresses,
or signed URLs. A server error answers `internal error`, an upstream failure `upstream error` or `upstream rejected
the credentials`, and a client error caused by a network, file or database error the status text (`bad request`).
Each of these answers carries a request ID, in its message and in the `X-Request-Id` response header, and the full
error is logged with the same `request_id`: users quote the ID, operators find the cause. Validation messages
(`invalid version`, a quota exceeded) are shown as they are.

## Prometheus metrics

`GET /metrics` serves the metrics of the node it reaches, in the Prometheus text format. Scrape every node (not
the load balancer): counters are per node, and Prometheus adds the `instance` label.

```yaml
metrics:
  enabled: true      # STASHYARD_METRICS_ENABLED: false removes /metrics
  listen: ""         # STASHYARD_METRICS_ADDR: serve /metrics on its own address, e.g. ":9090"
  public: false      # STASHYARD_METRICS_PUBLIC: let anyone scrape /metrics on the main port
  token: ""          # STASHYARD_METRICS_TOKEN (or _FILE): scrapes may send "Authorization: Bearer <token>"
```

Metrics show repository names and traffic, so they are not public by default:

- With `metrics.listen`, `/metrics` is served only on that address, which clients and the load balancer should
  not reach. There it is open, unless a token is set, which is then required. This is the recommended setup, and
  the Helm chart's default (port 9090).
- Without it, `/metrics` is on the main port and needs the token or an admin's credentials (an admin API key as
  a bearer token), unless `metrics.public` is true (then only a configured token is required).

A Prometheus scrape config for a separate metrics port, with a token:

```yaml
scrape_configs:
  - job_name: stashyard
    authorization:
      credentials_file: /etc/prometheus/stashyard-metrics-token
    static_configs:
      - targets: ["192.0.2.11:9090", "192.0.2.12:9090"]
```

The [Helm chart](install/kubernetes-aks.md) serves metrics on a `metrics` container and Service port (9090,
`metrics.port`), which the Ingress does not route to; it annotates pods with `prometheus.io/scrape`, `/port` and
`/path` (`metrics.podAnnotations`), and can create a prometheus-operator ServiceMonitor for the `metrics` port
(`metrics.serviceMonitor.enabled`).

### Requests

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_http_requests_total` | counter | `handler`, `format`, `repository`, `kind`, `method`, `code` |
| `stashyard_http_request_duration_seconds` | histogram | `handler`, `format`, `kind` |
| `stashyard_http_response_bytes_total` | counter | `handler`, `format`, `kind` |
| `stashyard_http_requests_in_flight` | gauge | |

`handler` is `format` for package format endpoints (with `format` set to the format's name, such as `npm` or
`docker`), `api`, `portal`, `health`, `metrics`, `artifactory` (the
[Artifactory-compatible API](artifactory.md) under `/artifactory/`) or `other`. `repository` and `kind` (`local`, `remote`,
`virtual`) are those of the repository the request addresses (for a virtual repository, the virtual one, not the
member that held the file); they are empty when the request addresses no existing repository, so unknown names
cannot create series. Methods outside the usual set are counted as `OTHER`. Latency is measured from the request
line to the last byte of the response, so large downloads take as long as the client takes to read them.

### Cache

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_cache_requests_total` | counter | `format`, `repository`, `result` (`hit`, `miss`) |

Counted for successful (2xx and 304) requests to remote and virtual repositories. A request is a `miss` when the
node contacted an upstream to answer it (including re-checking expired metadata and waiting on another client's
download of the same file), a `hit` otherwise. The cache hit ratio is

```promql
sum(rate(stashyard_cache_requests_total{result="hit"}[5m])) / sum(rate(stashyard_cache_requests_total[5m]))
```

### Upstreams

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_upstream_requests_total` | counter | `upstream`, `method`, `result` (`2xx`, `3xx`, `4xx`, `5xx` or `error`) |
| `stashyard_upstream_request_duration_seconds` | histogram | `upstream` (time to the response headers) |
| `stashyard_upstream_retries_total` | counter | `upstream` (retried requests and bodies resumed with a Range request) |
| `stashyard_upstream_fetches_total` | counter | `upstream`, `result` (`ok`, `not_found`, `auth`, `rate_limited`, `canceled`, `error`) |
| `stashyard_upstream_received_bytes_total` | counter | `upstream` |
| `stashyard_upstream_singleflight_shared_total` | counter | `scope` (`node`, `cluster`) |
| `stashyard_upstream_error_pages_total` | counter | `upstream` (HTTP 200 answers recognised as an error page, such as a rate-limit page, and never cached; see [configuration](configuration.md#upstream-rate-limits)) |
| `stashyard_upstream_rate_limited_total` | counter | `host` (upstream answers that rate limit Stashyard: `429`, `503`, or a known rate-limit page; see [configuration](configuration.md#upstream-rate-limits)) |
| `stashyard_upstream_unverified_total` | counter | `format`, `upstream` (files cached from an upstream that publishes no checksum for them) |

A fetch is one download or document with all its retries; `error` there means the upstream failed after every
attempt, `rate_limited` that it kept rate limiting for longer than the remote's `rateLimitWait` (the client got a
`503` with `Retry-After`). `upstream` is the name of the remote repository the request was made for (not the URL's host: upstreams
supply download links on any host, which would make the series unbounded). `rate_limited_total` is the exception:
rate limits are per host, so it is labelled with the host the request went to, in practice a remote's URL host or
one of its `fileHosts`; past 100 distinct hosts on a node, further ones are counted as `other`. `singleflight_shared` counts fetches
that did not go to the upstream because another client was already downloading the same file: on the same node
(`node`), or on another node, found done (or failed, an upstream `404` say) after waiting for the cluster-wide lock (`cluster`).

### Vulnerability gate

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_vuln_gate_decisions_total` | counter | `repository`, `outcome` (`allowed`, `reported`, `blocked`, `error`) |
| `stashyard_vuln_gate_unplaced_total` | counter | `repository`, `type` (`deb`, `apk`, `rpm`) |
| `stashyard_vuln_image_scan_duration_seconds` | histogram | `scanner`, `result` (`ok`, `error`) |
| `stashyard_vuln_archive_scan_duration_seconds` | histogram | `scanner` (`none` for an archive not scanned), `result` (`ok`, `error`, `skipped`: over a limit, unsafe or unreadable, see [Package archives](vulnerabilities.md#package-archives)) |
| `stashyard_vuln_trivydb_refreshes_total` | counter | `result` (`imported`, `unchanged`, `error`) |
| `stashyard_vuln_trivydb_import_duration_seconds` | histogram | `phase` (`download`, `stage`, `swap`) |
| `stashyard_idp_refresh_failures_total` | counter | `provider` (OIDC refresh checks that failed without the provider refusing the token) |
| `stashyard_scim_requests_total` | counter | `provider`, `resource`, `method`, `code` (SCIM provisioning requests; `provider` is empty when the token was refused) |

`allowed` is a download that was checked and passed (downloads the gate does not check, such as files without
package coordinates or repositories with the gate off, are not counted); `reported` is a failed check in
report-only mode; `error` a download refused because the check could not be made.
Blocked downloads are also in the event log (`GET /api/v1/vulnerabilities/events`).
`unplaced` counts downloads of distribution packages (`.deb`, `.apk`, `.rpm`) the gate could not check because
their package URL names no distribution release: they are served unchecked. Set the `distribution` of the
repository that holds them (see [Distribution packages](vulnerabilities.md#distribution-packages-apt-apk-rpm));
each node also logs a warning for such a repository, at most once an hour.
The [Trivy DB](vulnerabilities.md#trivy-db) import reads the database and stages its advisories without holding
the advisory feeds' lock (`stage`), then swaps them in holding it (`swap`): a long `swap` delays OSV refreshes, not
downloads.

### Storage

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_storage_operations_total` | counter | `operation` (`put`, `get`, `stat`, `move`, `delete`, `list`, `ping`), `result` (`ok`, `not_found`, `error`) |
| `stashyard_storage_operation_duration_seconds` | histogram | `operation` (`get` until the object is open; `put` the whole upload) |
| `stashyard_storage_written_bytes_total` | counter | |
| `stashyard_storage_stored_bytes` | gauge | bytes in the object store, each distinct blob once |
| `stashyard_storage_blobs` | gauge | |
| `stashyard_blob_cache_requests_total` | counter | `result` (`hit`, `miss`): blob reads looked up in the node's disk cache |
| `stashyard_blob_cache_evictions_total` | counter | blobs evicted to stay under `storage.cache.maxSize` |
| `stashyard_blob_cache_bytes` | gauge | bytes in the node's disk cache, including space reserved by fills in progress |
| `stashyard_blob_cache_entries` | gauge | blobs in the node's disk cache |
| `stashyard_blob_cache_discarded_total` | counter | `reason` (`size`: not the blob's size, such as a file cut short by a crash; `digest`: content not matching, found when a file kept from before a restart is first read; `unreadable`: a read error): cached files removed |
| `stashyard_blob_checksums_filled_total` | counter | blobs stored before SHA-1 and MD5 were recorded at ingest that the `blob.checksums` job gave them |
| `stashyard_blob_checksums_failed_total` | counter | `reason` (`missing`: no object; `unreadable`: a read error or content not matching its digest): blobs the job skips until its retry (7 days) |
| `stashyard_blob_checksums_pending` | gauge | approximate blobs still without SHA-1 and MD5: those the job could not read and that still have none (counted at each refresh once a pass has finished), plus, during a pass, those after its cursor as of its last run (counted in the next 10,000 blobs, extrapolated past them from the table statistics, or only that count, a lower bound, before the table was first analysed); absent before the first run or when the count failed |
| `stashyard_repository_artifacts` | gauge | `repository`, `format`, `kind` |
| `stashyard_repository_bytes` | gauge | `repository`, `format`, `kind` (logical: shared content counts in each repository) |
| `stashyard_repository_trash_bytes` | gauge | `repository`, `format`, `kind` |
| `stashyard_repository_quota_bytes` | gauge | `repository`, `limit` (`soft`, `hard`): only limits that are set |
| `stashyard_repository_quota_artifacts` | gauge | `repository`, `limit` (`soft`, `hard`): only limits that are set |
| `stashyard_quota_refusals_total` | counter | `repository`, `limit` (`bytes`, `artifacts`): uploads and restores refused by a hard quota |
| `stashyard_quota_warnings_total` | counter | `repository`: uploads that left the repository over a soft quota |

See [Storage quotas](how-to/storage-quotas.md) for what the repository gauges count and alert examples.

After an upgrade to a release with migration 21, `stashyard_blob_checksums_pending` falls to zero as the
`blob.checksums` job reads the store (see `blob.checksums` in [Configuration](configuration.md)). A value that stays
above zero once it has levelled off counts blobs that failed: `stashyard_blob_checksums_failed_total` says why, and
`missing` objects deserve the same attention as a failed GC or a lost restore. Uploading the same content again
gives such a blob its checksums, and the gauge drops at its next refresh.

### Jobs

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_jobs` | gauge | `kind`, `state` (`queued`, `running`, `failed`) |
| `stashyard_jobs_oldest_queued_seconds` | gauge | age of the oldest job that is due and waiting for a worker |
| `stashyard_job_runs_total` | counter | `kind`, `result` (`succeeded`, `retry`, `failed`, `released`, `lease_lost`) |
| `stashyard_job_duration_seconds` | histogram | `kind` |

### Exports

Copies of uploads to export targets ([Export uploads to Azure Blob or S3](how-to/export-targets.md)).

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_exports_total` | counter | `result` (`succeeded`, `skipped`: superseded by a newer change, no longer what the repository holds, or its target removed, `retry`, `failed`, `released`, `lease_lost`) |
| `stashyard_export_queue_depth` | gauge | `state` (`pending`: waiting, running or to be retried; `failed`: out of attempts, kept until retried) |
| `stashyard_export_lag_seconds` | gauge | age of the oldest pending export (0 when none) |

`stashyard_exports_total` counts attempts on the node that made them. An export whose node died after its last
attempt is counted as `failed` by the node that re-claims it (it is marked failed without another attempt), and
`lease_lost` by a node that stopped an export because its lease was taken over or could not be renewed.

### Webhooks

Deliveries of repository events to webhooks ([Send repository events to webhooks](how-to/webhooks.md)).

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_webhook_deliveries_total` | counter | `result` (`succeeded`, `retry`, `failed`, `released`, `lease_lost`) |
| `stashyard_webhook_queue_depth` | gauge | `state` (`pending`: waiting, running or to be retried; `failed`: out of attempts, kept in the delivery log until pruned) |
| `stashyard_webhook_lag_seconds` | gauge | age of the oldest pending delivery (0 when none) |

`stashyard_webhook_deliveries_total` counts attempts on the node that made them, like `stashyard_exports_total`.

### Replication

Cross-site replication ([Replication](replication.md)). The home side: the feed peer sites read, and the
requests they make.

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_replication_requests_total` | counter | `peer` (empty when the key was refused), `endpoint` (`info`, `repositories`, `repository`, `feed`, `snapshot`, `record`, `blob`, `other`), `code` |
| `stashyard_replication_sent_bytes_total` | counter | blob bytes sent to peer sites |
| `stashyard_replication_sequenced_total` | counter | feed rows the sequencer numbered on this node (only the node that runs it counts) |
| `stashyard_replication_feed_pruned_total` | counter | `reason` (`read`: every peer following the repository had read them, `expired`: older than `replication.feedRetention`, so a peer that had not read them must resync) |
| `stashyard_replication_feed_restarts_total` | counter | times the sequencer on this node started a new feed because the database server changed (a restore or a failover); every peer resyncs |
| `stashyard_replication_feed_identity_unverified` | gauge | 1 while the sequencer on this node cannot read the server's system identifier or WAL timeline ([Restores and failovers](replication.md#restores-and-failovers)) |
| `stashyard_replication_feed_retained_rows` | gauge | `state` (`sequenced`: estimated from PostgreSQL's table statistics, so it lags until autovacuum or ANALYZE runs; `pending`: waiting for the sequencer, counted) |
| `stashyard_replication_feed_oldest_seconds` | gauge | age of the oldest row kept (0 when none) |
| `stashyard_replication_feed_unsequenced_seconds` | gauge | age of the oldest row the sequencer has not numbered yet (0 when none) |

The gauges are read from the database like the queue gauges below. Alert on
`increase(stashyard_replication_feed_pruned_total{reason="expired"}[1h]) > 0` (a peer missed changes and must
resync), on `stashyard_replication_feed_oldest_seconds` nearing the retention, and on
`stashyard_replication_feed_unsequenced_seconds` above a few minutes (no node runs the sequencer).

The replica side: the puller that copies repositories declared with `local.replica` from their home sites. The
counters count on the node that runs the puller; the gauges are reported only by that node (one per cluster), so
aggregate them with `max`.

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_replication_lag_seconds` | gauge | `peer`, `repository`: age of the oldest change of the home the replica has not applied, as of its last pull (0 when caught up) |
| `stashyard_replication_lag_events` | gauge | `peer`, `repository`: changes of the home the replica has not applied, as of its last pull |
| `stashyard_replication_replica_state` | gauge | `peer`, `repository`, `state` (`backfill`, `live`, `stalled`, `diverged`, `paused`): 1 for the replica's state |
| `stashyard_replication_peer_last_contact_seconds` | gauge | `peer`: seconds since the home last answered the puller |
| `stashyard_replication_home_nodes_without_feed` | gauge | `peer`: nodes of the home whose build does not write the feed, as the home last reported; changes they commit never reach the replica |
| `stashyard_replication_nodes_without_replica` | gauge | live nodes of this site whose build does not know replicas: they accept writes to replicas, which the reconcile later moves to the trash (reported while the site has replicas) |
| `stashyard_replication_divergence_open` | gauge | `peer`, `repository`: open divergence entries of the replica, changes it did not apply and an administrator must resolve ([Divergence](replication.md#divergence)) |
| `stashyard_replication_kept_paths` | gauge | `peer`, `repository`: paths whose replica version an administrator kept although the home's differs; the replica does not converge them until the home changes them again |
| `stashyard_replication_applied_total` | counter | `result` (`applied`, `deleted`, `unchanged`, `parked`: a hold or release at the replica kept the change as divergence, `failed`): changes the puller converged |
| `stashyard_replication_bytes_total` | counter | blob bytes the puller downloaded from homes |
| `stashyard_replication_digest_mismatch_total` | counter | blobs whose content did not match the digest and size the home named; never stored |
| `stashyard_replication_resyncs_total` | counter | `reason` (the home's error code: `cursor_expired`, `cursor_mismatch`, `feed_changed`, `cursor_ahead`, `repository_replaced`): replicas started again from a snapshot |
| `stashyard_replication_link_key_failures_total` | counter | `peer`: times the home's signing material did not open with the link key this site holds (none, or not the home's) |

Alert on `max by (peer, repository) (stashyard_replication_lag_seconds) > 600`, on
`max by (peer, repository) (stashyard_replication_replica_state{state=~"stalled|diverged"}) == 1`, on
`max by (peer) (stashyard_replication_peer_last_contact_seconds) > 300`, on
`max by (peer) (stashyard_replication_home_nodes_without_feed) > 0`, on
`max(stashyard_replication_nodes_without_replica) > 0`, on
`max by (peer, repository) (stashyard_replication_divergence_open) > 0`, and on any increase of
`stashyard_replication_digest_mismatch_total`, `stashyard_replication_resyncs_total` or
`stashyard_replication_link_key_failures_total`.

### Secrets

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_secrets_on_old_keys` | gauge | `key_id`: stored secrets sealed with a master key other than the current one (`unknown`: values from before key IDs that no configured key opens) |
| `stashyard_secrets_unreadable` | gauge | stored secrets that could not be read (a sealed file's blob) or parsed; the keys they need are unknown |

Every previous key (`secrets.previousKeys`) has a series, so it reads 0, rather than disappearing, once nothing
needs that key. Remove a previous key only while both read 0. Each node reads the counts from the database about every 5 minutes, with its own keys. See
[Rotating the master key](how-to/rotate-master-key.md).

### Nodes and runtime

| Metric | Type | Labels |
|--------|------|--------|
| `stashyard_build_info` | gauge | `version`, `commit` (always 1) |
| `stashyard_db_pool_connections` | gauge | `state` (`acquired`, `idle`, `constructing`) |
| `stashyard_db_pool_max_connections` | gauge | |
| `stashyard_db_pool_acquires_total` | counter | |
| `stashyard_db_pool_empty_acquires_total` | counter | acquires that waited because no connection was idle |
| `stashyard_db_pool_canceled_acquires_total` | counter | |
| `stashyard_db_pool_acquire_seconds_total` | counter | |
| `stashyard_db_retries_total` | counter | `op` (`read`, `tx`: a transaction that never committed, `lock`: taking an advisory lock): database work run again after a failover, a restart or a lost connection |
| `stashyard_db_pool_resets_total` | counter | `reason` (`read_only`): times the node dropped all its database connections because their server turned read-only ([High availability](ha.md#database-failover)) |
| `stashyard_db_waiting_for_writable` | gauge | 1 while the node's database server is read-only and the node waits for a writable server before reconnecting; reads continue on its open connections ([High availability](ha.md#database-failover)) |
| `stashyard_db_writable_probe_failures_total` | counter | attempts to reach a writable database server that failed during such a wait |
| `stashyard_cluster_stats_refreshed_timestamp_seconds` | gauge | when the job and storage gauges were last read |
| `go_*`, `process_*` | | the Go runtime and process metrics of the standard Prometheus client |

The job queue, export and webhook queues, replication feed, storage and repository gauges describe the whole cluster: every node reports the same values,
read from the database in the background about every 5 minutes (never during a scrape, since it scans the job
tables and the blob table; the repository gauges come from counters kept with every change), and appear after a
node's first read. Aggregate them with `max`, not `sum`.
`stashyard_jobs_oldest_queued_seconds`, `stashyard_export_lag_seconds` and `stashyard_webhook_lag_seconds` are
computed at scrape time from the last read. Alert on `stashyard_export_queue_depth{state="failed"} > 0` and on a
lag that keeps growing; for webhooks, on `increase(stashyard_webhook_deliveries_total{result="failed"}[1h]) > 0`.

## Grafana dashboard

Import [`deploy/grafana/stashyard-dashboard.json`](https://github.com/InfiniteDepo/stashyard/blob/main/deploy/grafana/stashyard-dashboard.json) (Dashboards, New,
Import) and pick a Prometheus data source. It has an overview row (request rate, error ratio, cache hit ratio,
blocked downloads, storage, job queue, nodes) and rows for requests, upstreams, the vulnerability gate, storage and
jobs, and node runtime, filtered by node and format. It only uses the metrics listed above.

## Tracing (OpenTelemetry)

Tracing is off unless an OTLP endpoint is configured with the standard OpenTelemetry environment variables. Spans
are exported over OTLP/HTTP (protobuf):

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.example.org:4318
# optional: OTEL_EXPORTER_OTLP_HEADERS, OTEL_TRACES_SAMPLER=parentbased_traceidratio, OTEL_TRACES_SAMPLER_ARG=0.1,
# OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES=deployment.environment=prod
```

`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` works too; `OTEL_SDK_DISABLED=true` or `OTEL_TRACES_EXPORTER=none` turn
tracing off again. Every request gets a server span (named by its HTTP method; health and metrics requests are
not traced) that continues a W3C `traceparent` the client sent, and every upstream request a client span. Trace
context is not forwarded to upstreams. Spans never record a URL's query string or user info, which can carry
credentials (Git LFS and Hugging Face `?token=` links, presigned object store URLs). The service name defaults to `stashyard` and the instance ID to the node ID.
