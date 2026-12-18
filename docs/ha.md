---
title: "High availability"
description: "Run Stashyard as stateless nodes behind a load balancer, on PostgreSQL and S3 or Azure Blob: coordination, failure modes, database failover, rolling upgrades."
---
# High availability

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository, and high availability is part of its
open source build: there is no paid tier or licence key to unlock it, and the same binary runs one node or many.

Stashyard runs as any number of identical nodes behind an HTTP load balancer, without sticky sessions. Nodes keep no
state of their own: PostgreSQL holds every piece of metadata and coordination, and the object store holds the
content. Losing a node loses nothing; the database and the object store carry the availability of the whole
service. This page covers how nodes coordinate, what happens when each part fails, how to set up database failover,
and how to scale out and upgrade. For installation, see [Kubernetes (AKS)](install/kubernetes-aks.md),
[VM (systemd)](install/vm.md) and [Proxmox VE](install/proxmox.md); for node settings, see
[Configuration](configuration.md#high-availability).

## Topology

```text
               clients (npm, docker, mvn, pip, ...)
                              |
                   HTTP load balancer          health check: GET /readyz
                /             |             \
        stashyard-1     stashyard-2  ...  stashyard-N      identical, stateless; optional local blob cache
            |      \          |          /      |
            |       PostgreSQL (primary)        |          all metadata, locks, jobs, notifications
            |       + standby for failover      |
             \                                 /
              object store (Azure Blob, S3, shared filesystem)  content, addressed by sha256
```

- **Nodes**: two or more, on different hosts and, where there are any, different zones. Give each a distinct
  `node.id`. The Helm chart spreads replicas across nodes and zones by default (see [Scaling out](#scaling-out)).
- **Load balancer**: any, as long as it streams request and response bodies without buffering them, routes on
  `/readyz`, and retries a request on another node only when the connection to a node failed (not on an HTTP error,
  which may be an upstream registry's answer). `deploy/compose/nginx.conf` is a working example.
- **PostgreSQL 16 or later**: a primary, with a standby and a way to promote it for failover (see
  [Database failover](#database-failover)).
- **Object store**: Azure Blob, an S3-compatible store, or a filesystem every node mounts (CephFS, NFS). Its own
  redundancy (zone-redundant storage, erasure coding) is its availability.

## How nodes coordinate

PostgreSQL is the single source of truth ([ADR 0004](adr/0004-postgres-source-of-truth-stateless-nodes.md)). Nodes
never talk to each other.

- **Uploads** stream to the object store under a temporary key while their sha256 is computed, move to their
  content-addressed key, and are recorded in one transaction ([ADR 0005](adr/0005-content-addressed-blob-storage.md)).
  The commit is the moment an upload exists: when the upload request returns success, every node serves it.
- **Cache invalidation**: changes that nodes cache (repository settings, users and permissions, vulnerability
  policy, run-time settings) publish a `NOTIFY` in the transaction that makes them, so it is delivered only if the
  change commits. Each node keeps one `LISTEN` connection and drops the cached entry. Correctness never depends on
  the notification: cached entries also expire (repositories after 30 seconds), and whenever the listener
  reconnects every cache is emptied, since notifications may have been missed. Format metadata (npm packuments,
  `maven-metadata.xml`, OCI tag lists) is generated from the database on each request and is always current.
- **Advisory locks** serialize work that must not run twice at once: a cold download of the same remote file
  (single-flight across the cluster: one node fetches, the others wait and then serve the stored result), a
  repository's cleanup run, read-modify-write of format metadata (npm dist-tags), migrations and the bootstrap of the
  first admin ([ADR 0006](adr/0006-postgres-job-queue-and-locks.md)). A lock belongs to a database session: if its
  node dies or is cut off, the server ends the session and frees the lock. Database connections use TCP keepalives
  on both ends: the server drops a silent node within about 25 seconds, and a node drops a connection to a server
  that vanished (a crash, a killed container) within `database.tcpUserTimeout` (15 seconds by default), whether it
  was idle or waiting for an answer (on Linux, `TCP_USER_TIMEOUT` bounds unacknowledged data).
- **Background jobs** (scans, advisory feed refreshes, scheduled cleanup, exports and webhook deliveries) are rows
  that any node claims with `FOR UPDATE SKIP LOCKED` under a one-minute lease it extends while it works. A node that
  dies stops extending its leases, and another node claims the work again. Job handlers are idempotent.
- **Blob garbage collection** deletes a blob only after nothing has referenced it for the grace period (`gc.grace`,
  24 hours by default), so uploads in flight and multi-step pushes (an image's layers before its manifest) are never
  collected, whichever node handles them.

## Failure modes

| Failure | What clients see | What happens |
| --- | --- | --- |
| A node dies or is stopped | Requests in flight on that node fail; everything else continues. | The load balancer stops routing to it (connection errors, `/readyz`). An upload cut off is never committed, so no partial artifact appears; the client retries. A download cut off resumes with a range request through another node. The node's locks are freed when the database drops its sessions, and its jobs are claimed again when their leases expire (at most a minute). A node shut down cleanly first turns `/readyz` false and drains its requests (`server.shutdownTimeout`). |
| The database restarts or crashes | Requests fail with `503 Service Unavailable` and `Retry-After` until it accepts connections again, then everything continues; no node restarts. | Broken pooled connections are discarded (a connection idle for over a second is checked before use), and a transaction that failed before its `COMMIT` is run again on a new connection. The notification listener reconnects and empties the caches. `/readyz` is false meanwhile. |
| The database fails over to a standby | Writes fail with `503` between the demotion and the promotion, then everything continues. Reads keep working through a fenced primary's open sessions; after a crash they fail like writes. Nothing a node acknowledged is lost if the standby was synchronous. | Nodes connect only to a writable server. When a server that turned read-only refuses a write, the pool's connections are dropped once a writable server accepts a connection; the notification listener also checks its server every 5 seconds and moves to the new primary. Advisory locks are only ever taken on a writable server, and work under a lock whose session ended rolls back. Reads and transactions that never committed are retried on the new primary. See [Database failover](#database-failover). |
| A network partition between a node and the database | That node's requests fail; other nodes continue. | The node's `/readyz` fails, so the load balancer routes around it. The database drops the node's sessions after about 25 seconds of silence, which frees its locks (other nodes waiting for one proceed then); its jobs are claimed again after their lease. |
| A network partition between the load balancer and a node | None, beyond requests in flight to it. | The load balancer marks the node down. The node may keep running background jobs, which is harmless: they are coordinated through the database. |
| The object store is unavailable | Uploads and downloads of content fail; nothing is half-written. | `/readyz` is false on every node. An upload's bytes reach the object store before anything is recorded, so a failed upload commits nothing; its temporary object is removed by garbage collection. A node with a local blob cache still serves the hot blobs it holds. |
| The load balancer fails | Everything, until it is back. | Run it redundantly: a cloud load balancer, or two instances with a floating address (keepalived). |

## Recovery targets

Each is measured in CI on every pull request that changes code, in the job named, and the measured values appear in
the job's summary. A check fails when its target is missed.

| Event | Target | Check (CI job) | Measured |
| --- | --- | --- | --- |
| A node is killed under load, behind the load balancer | Fewer than 1% of the requests in flight at the kill or begun after it fail; back to normal within 5 seconds: every request ending later succeeds in under a second | `TestNodeKilledUnderLoad` (`ha`): 8 clients reading and writing through the load balancer for 3 seconds, the kill, then 15 more | 0 of about 7,700 such requests failed; normal at once; slowest request after the kill 501–517 ms, p99 15–35 ms before and after |
| The database fails over, the old primary fenced first | Writes resume within 30 seconds of the promotion; reads of stored files never fail, through either node | `TestDatabaseFailover`, fence (`ha-failover`) | Writes resumed 0.35–1.4 s after the promotion; 0 of about 900 reads failed |
| The database primary crashes, then the standby is promoted | Writes resume within 30 seconds of the promotion | `TestDatabaseFailover`, crash (`ha-failover`) | Writes resumed 0.9 s after the promotion; 2–3 of about 450 reads failed (reported, not checked: no node is connected to any server until the promotion) |
| A rolling upgrade from the latest release, one node at a time | No failed request | `TestRollingUpgrade` (`ha-upgrade`) | 0 of about 7,200 requests failed |
| Two sites replicating | p99 time for an upload to appear at the other site within 4 × `replication.peerTimeout` + `replication.pullInterval`, the time within which a cut link shows ([replication](replication.md)): 20.2 s in the test stack | `TestTwoSiteReplicationLag` (`ha-twosite`): 100 uploads through both nodes of site A, polled at site B | p50 190 ms, p99 329 ms, max 1.0 s; none missing |

The load balancer decides how a dead node looks to clients. Open-source nginx (deploy/compose/nginx.conf) checks
nodes passively: a request whose connection to a node fails is retried on the other node, and the failed node is
skipped for `fail_timeout` (5 s). Then one request tries it again, and waits `proxy_connect_timeout` before its retry,
because a killed container's address does not refuse connections, it stays silent. That wait comes back every
`fail_timeout` for as long as the node is down, so keep `proxy_connect_timeout` well under a second (500 ms in the
example; a connection inside a data centre opens in about a millisecond). With 2 s, the test measured slow requests
every 5 seconds, normal service only 14–15.5 s after the kill. A load balancer with active health checks (a cloud
load balancer on `/readyz`, HAProxy, nginx Plus) stops sending requests to the node altogether.

Known gap: a request whose database query is in flight when the server crashes can answer `500` instead of `503`, as
the lost connection is not always recognised as one (a crash, not a fenced failover).

## Database failover

A failover moves the writable primary to a standby. Stashyard follows it on its own, without a restart:

- **It only uses a writable server.** Every new connection checks the server accepts writes
  (`target_session_attrs=read-write`; Stashyard sets it when the URL does not). A URL may list several hosts, and the
  first writable one is used: `postgres://stashyard@db-a.example.org:5432,db-b.example.org:5432/stashyard`. A standby
  is never used, so no write ever reaches one.
- **It leaves a demoted primary.** When a write is refused because the server is read-only (`SQLSTATE 25006`) and
  the server reports itself read-only as a whole (`in_hot_standby` or `default_transaction_read_only`, which
  PostgreSQL 14 and later send to clients whenever they change), the pool's connections are dropped as soon as a
  writable server accepts a connection (tried every half second), and new connections go to it. Until then the
  connections stay: while the old primary is fenced and the standby not yet promoted, no server takes writes, but
  reads keep working on the sessions already open. Each try connects as the pool does (with an Entra token where
  `database.entraAuth` is set), always only to a writable server whatever `target_session_attrs` the URL sets, and
  gives a host 2 seconds to answer. So after the promotion, reads may still go to the fenced old primary for about
  half a second plus one try: up to 2 seconds for each host in the URL that drops packets without answering. The
  node logs a warning when it starts waiting and a line when it reconnects; `stashyard_db_waiting_for_writable` is 1
  meanwhile. A write refused only because its own transaction is read-only drops nothing. The notification listener checks its server every 5 seconds, so it also moves when a demotion closes
  no connection.
- **Its locks hold only on a writable server, and only while their session lives.** A lock is taken in the same
  statement that checks the server is writable, and dropped again if it is not: a demoted primary still grants
  locks that nodes on the new primary would not see. A lock belongs to its database session; when that session ends
  (a failover, the server restarting, a node cut off), another node can take the lock. Work done under a lock
  either runs on the lock's own session (single-flight downloads, cleanup runs, image scans), so it fails with that
  session, or is fenced: each of its transactions checks, as its last statement, that the lock's session still
  lives, and rolls back if not (format metadata such as npm dist-tags, vulnerability feed imports). Either way a
  node that lost its lock cannot write over the work of the node that took it; a download interrupted so may be
  fetched from the upstream again. The check and the commit are not one atomic step, so the session ending in the
  moment between them still lets that one transaction commit; a failover takes far longer than that window. Two
  startup tasks are not fenced, as they write the same result however often they run: creating the initial admin
  (only if no enabled admin exists) and applying the configuration file.
- **It retries what is safe.** Idempotent reads, and transactions that failed before their `COMMIT` was sent (the
  connection lost, the server read-only or shutting down), are retried a few times over about a second and a half
  on new connections. A `COMMIT` whose outcome is unknown (the connection lost after it was sent) is never retried:
  the request fails and the client retries it. If the commit did go through, the retried upload finds the same file
  at the same path (the same content, content type, metadata, package coordinates and uploader) and succeeds with
  the stored artifact, whether or not overwrites are allowed; it changes nothing and records no second event
  (webhook, export). A file that differs in any of these is still refused where overwrites are not allowed
  (`409 Conflict`), and overwrites where they are. Formats that refuse to publish a version twice whatever its
  content (npm, Helm, Go modules) still refuse such a retry.
- **It notices a vanished server.** A primary that crashes, or whose host or VM dies, closes nothing: requests
  waiting on its connections would wait for the kernel's retransmissions, about 15 minutes. Nodes drop a connection
  whose sent data or keepalive probes stay unacknowledged for `database.tcpUserTimeout` (15 seconds by default,
  Linux), and the requests on it fail and are retried. Lower values notice a failover sooner, but any network stall
  that long (a VM live migration, a load balancer's or a network path's hiccup) then drops every connection: the
  requests on them fail with `503`, and commits in flight are left unacknowledged (clients retry them; see above).
  Keep it above the longest stall your network has, and well below your clients' timeouts.
- **It tells clients to retry.** A request that fails because the database is unavailable (no writable server,
  the connection lost, a lock lost with its session) is answered `503 Service Unavailable` with `Retry-After`, which
  clients and proxies retry, and a fixed message: the error, which may name database hosts, is only logged. A
  remote download interrupted by a failover is fetched again on the new primary, where another node may already
  have stored it, rather than failing the clients waiting for it.

What remains the database's job: promoting a standby, and fencing the old primary so it accepts no more writes. Use
synchronous replication if an acknowledged upload must survive a failover: with asynchronous replication, the last
transactions before the primary failed may be missing on the standby.

### Azure Database for PostgreSQL flexible server

Enable high availability (zone-redundant, or same-zone) on the server. The standby is synchronous, and on a failover
the server's host name moves to the new primary, so the usual single-host URL is enough:

```sh
az postgres flexible-server update -g $RG -n $PG --high-availability ZoneRedundant
```

Connections drop during the failover (typically one to two minutes); nodes reconnect on their own and `/readyz` is
false meanwhile. Test it with a planned failover: `az postgres flexible-server restart -g $RG -n $PG --failover
Planned`. Entra authentication ([Configuration](configuration.md#azure-database-for-postgresql-with-entra-id)) works
across failovers: each new connection gets its own token.

### Patroni (VMs, Proxmox, bare metal)

Patroni promotes a standby and demotes the old primary, with a consensus store (etcd, Consul) so that only one
server is ever writable. Either list every member in the URL, so nodes find the primary themselves:

```text
postgres://stashyard:secret@pg-1.example.org:5432,pg-2.example.org:5432,pg-3.example.org:5432/stashyard?sslmode=verify-full
```

or point nodes at an address that always leads to the primary: HAProxy health-checking Patroni's REST API
(`GET /primary` on port 8008), or a virtual IP managed by Patroni's callbacks or vip-manager. Turn on
`synchronous_mode` in Patroni for no loss of acknowledged changes. On Kubernetes, operators such as CloudNativePG
give a `-rw` service that follows the primary; use it as the host.

### Testing failover

CI's `ha-failover` job runs the two-node stack with a streaming standby (`test/ha/failover`, built with
`pg_basebackup` and `standby.signal`) and keeps uploading and reading back through both nodes while the database
fails over (`TestDatabaseFailover` in `test/ha`), twice: once demoting the primary while its sessions stay open,
promoting the standby and only then killing the old primary, and once killing the primary outright before the
promotion. Clients retry a failed upload at the same path, in a repository that allows overwrites and one that
does not. The test requires the service to resume within 30 seconds of the promotion with no failed request after
it, every acknowledged upload to be readable through both nodes, every stored file to have exactly one webhook
delivery and one queued export, each repository's usage to match its files, a slow single-flight download in flight
across the failover to serve every client and ask the upstream at most twice, no write to reach the standby before
its promotion, a change on one node to reach the other's cache, and single-flight downloads and cleanup runs to
still run once. It logs how many retried uploads had in fact been stored by their failed attempt.

## Scaling out

Add nodes: each one serves every request, so capacity grows with the node count until the database or the object
store is the limit.

- **Database connections**: each node opens up to `database.maxConns` connections (32 by default) plus one for
  notifications. Keep `maxConns` times the node count, plus headroom for administration, below the server's
  `max_connections`, or put PgBouncer in session mode in between (transaction mode breaks advisory locks and
  `LISTEN`).
- **Kubernetes**: the chart runs `replicaCount` replicas (two by default), with a
  PodDisruptionBudget (`maxUnavailable: 1`) and an optional HorizontalPodAutoscaler (`autoscaling.enabled`). Replicas
  prefer different nodes (soft pod anti-affinity on `kubernetes.io/hostname`) and spread evenly across nodes and
  zones (`topology.kubernetes.io/zone`), without ever blocking scheduling on a small cluster. Setting `affinity` or
  `topologySpreadConstraints` in values replaces the respective default; `affinity: {podAntiAffinity: {}}` turns the
  anti-affinity off.
- **Blob cache**: a node-local disk cache (`storage.cache`, [Configuration](configuration.md#blob-disk-cache)) takes
  hot downloads off the object store. Each node fills its own, and keeps it across restarts: in the chart
  (`storage.cache.volume`), an `emptyDir` or a generic ephemeral volume lasts as long as the pod, so it survives a
  container restart (a crash, an out-of-memory kill) but a rolling upgrade starts new pods with empty caches; a
  `hostPath` lasts as long as the node's directory, so a replacement pod on the same node finds the cache of the
  pod before it. A node with a cold or missing cache only reads more from the object store, so the cache never
  affects availability: a node serves while its index is rebuilt, and checks each kept file before serving it.

See [Performance](performance.md) for measured throughput.

## Rolling upgrades

Upgrade one node at a time; the old and new versions serve side by side meanwhile. Migrations run on startup under
an advisory lock, so only one node applies them, and they are expand/contract: a release's schema keeps working for
the previous minor release ([ADR 0008](adr/0008-own-migration-runner.md)).
`helm upgrade` replaces one pod at a time and never takes a ready replica away first (`maxUnavailable: 0`); on VMs,
upgrade each node behind the load balancer in turn ([VM upgrades](install/vm.md#upgrades)). CI's `ha-upgrade` job
replaces the nodes of a two-node stack from the latest release to the new version under steady reads and writes and
fails on any failed request. CI's `ha-twosite` job (`scripts/ha-twosite.sh`) runs two sites
with their own databases through replication's failure cases: a forced promotion and the old home's return, a
partition, a retention overrun, and a rolling upgrade of the home from the previous release.

A feature that every node must support waits for the upgrade to finish: replication
([Replication](replication.md)) cannot be turned on for a repository while a node of an earlier release
still sends heartbeats, since that node would leave its uploads out of the feed and drop the setting when it updates
the repository. The refusal (409) names the nodes; turn replication on once they are upgraded. The check runs only
when replication is turned on: a node of an earlier release started afterwards is not stopped. Finish upgrading
every node before you turn replication on, and do not start nodes of an earlier build once it is on (a rollback
included).

Replicas follow the same rule: a repository cannot be made a replica (`local.replica`) while a node of an earlier
release serves, as that node would accept writes to it (which the replica's reconcile would later move to its
trash) and drop the setting when it updates the repository. A node of an earlier release started afterwards shows
in each replica's status (`siteWarning`) and in `stashyard_replication_nodes_without_replica`; alert on it. It is
not refused or stopped: those two signals are the only sign of it.

Fencing a home and promoting a replica ([Promotion](replication.md#promotion)) are refused the same way, naming the
nodes, until every node supports them (the `replication-fence` feature). The check runs when they are asked for, so do not roll back
to a release without that feature while promotion state is in use:

- a node of an earlier release accepts writes to a fenced repository, which can then be lost when it is demoted
  (check that `stashyard admin replication homes` shows no fenced repository);
- its puller ignores what promotion parks or keeps, and converges `unreplicated` and kept paths to the home,
  overwriting the old home's writes (check that `stashyard admin replication divergence -status open` lists no
  `unreplicated` entry and `-status kept` lists nothing).

Nodes of the earlier release cannot be refused from the new code, and the database schema keeps working for them
(migrations only add), so these are checks to make before a rollback, not ones Stashyard makes.

### Upgrading to replication

The release that adds the replica side runs database migration 19, which adds a column to `artifacts`. Adding the
column is instant, but it takes PostgreSQL's ACCESS EXCLUSIVE lock on the table, so it waits for every transaction
that uses `artifacts` to finish, and meanwhile queues the uploads, downloads and deletes behind it. The migration
gives up after 10 seconds (`lock_timeout`): the node logs the error and does not start, nothing is changed, and the
next start retries. A long-running transaction (a report, a backup with `pg_dump` holding a transaction open, a
stuck session) makes every start fail until it ends; find it in `pg_stat_activity` and end it, or upgrade at a
quieter time. With a rolling upgrade, the nodes still on the previous release keep serving meanwhile. Migration 20
(promotion) takes the same lock on `repositories` and on the small replication tables, with the same limit.

### Upgrading to SHA-1 and MD5 checksums

Migration 21 adds the `sha1` and `md5` columns to `blobs`, with checks that are not validated against existing rows
(`NOT VALID`), so it does not scan the table: it is instant, but takes the same ACCESS EXCLUSIVE lock on `blobs`
with the same 10-second `lock_timeout` as migrations 19 and 20, and is retried at the next start if it gives up.
Nodes of the earlier release keep working with the new columns; their uploads are stored without SHA-1 and MD5,
which the backfill gives them later.

After the upgrade, the `blob.checksums` job reads every blob stored before it, once, from the object store, to
compute its SHA-1 and MD5: in effect a read of the **whole store**, with the request and egress costs of S3 or
Azure Blob storage, at 32 MiB/s by default (about 38 days per 100 TiB). See
[Blob checksums](configuration.md#blob-checksums) to plan for it, change the rate, or turn it off.

### Upgrading to the storage API

Migration 22 adds two indexes to `artifacts`: one by content and repository, so that finding a readable copy of some
content (a checksum deploy) skips copies in repositories the caller may not read, and one by repository and path in
byte order, so that folder info and listings read only the files under the folder. It drops nothing. Building each
reads the whole table and holds PostgreSQL's SHARE lock on `artifacts` until it is done. That lock lets reads
through (downloads, listings, searches) but **blocks every write to `artifacts`**: uploads, deletes, property
changes, files a remote fetches into its cache, the download counts written in the background, and VACUUM. In our
measurements each index takes up to about 0.7 seconds per million files, so writes wait up to about 1.5 seconds per
million files in all. The migration has the same 10-second `lock_timeout` as migrations 19 to 21 for getting the
lock (not for the build), and is retried at the next start if it gives up. On a large instance, upgrade at a quiet
time; nodes of the earlier release keep working with the new indexes.

### Upgrading to migration 23

Migration 23 drops the index on `artifacts` by content alone, which the index by content and repository (migration
22) replaces. It drops it `CONCURRENTLY`, outside a transaction, and so **blocks nothing**: it waits for the
transactions that use `artifacts` to finish, while reads and writes of `artifacts` go on, on every node, and new
ones do not queue behind it. A long-running transaction only makes it wait (the node starts once it is done); it has
no `lock_timeout` and does not give up. If the node stops part way (in Kubernetes, the Helm chart's startup probe
restarts a node still starting after 5 minutes), the next start runs it again, which is harmless. The node logs
"applying migration outside a transaction" before it starts, with a query that lists the sessions it waits for
(`pg_blocking_pids`). Nodes of the
earlier release keep working without the index: no query names it.

### Upgrading to migration 24

Migration 24 adds indexes on `blobs` by SHA-1 and MD5, for the checksum search under `/artifactory/`. It builds them
`CONCURRENTLY`, outside a transaction, the same way: uploads go on while they are built, it waits for open
transactions rather than blocking new ones, the node logs "applying migration outside a transaction" first, and a
start that stops part way runs it again. A build reads `blobs` once per index, a few seconds per million blobs.
Nodes of the earlier release keep working: no query of theirs needs the indexes.

## Metrics

All on `/metrics` ([Observability](observability.md)):

| Metric | Watch for |
| --- | --- |
| `/readyz` (load balancer health check) | A node out of rotation: its database or object store is unreachable, or it is draining. |
| `stashyard_http_requests_total{code=~"5.."}` | Failed requests, by node and handler. |
| `stashyard_db_pool_connections`, `stashyard_db_pool_empty_acquires_total` | A pool at its limit: raise `database.maxConns` or add nodes. |
| `stashyard_db_retries_total` | Database work retried after a failover, a restart or a lost connection. Bursts at a failover are expected; a steady rate is not. |
| `stashyard_db_pool_resets_total{reason="read_only"}` | A node found its database server read-only and reconnected: a failover, or a node pointed at a standby. |
| `stashyard_db_waiting_for_writable`, `stashyard_db_writable_probe_failures_total` | A node whose database server is read-only, waiting for a writable one before it reconnects (reads continue meanwhile). Expected between a fence and the promotion; for longer, no standby was promoted, or the node cannot reach it. |
| `stashyard_job_runs_total{result="lease_lost"}` | Jobs taken over after their node stopped extending the lease. |
| `stashyard_upstream_singleflight_shared_total{scope="cluster"}` | Downloads that waited for another node's fetch of the same file instead of fetching it again. |
| `stashyard_jobs_oldest_queued_seconds` | Jobs waiting for a worker: too few nodes, or a stuck queue. |
