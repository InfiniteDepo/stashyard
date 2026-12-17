---
title: "Architecture"
description: "How Stashyard is built: stateless Go nodes on PostgreSQL, content-addressed blob storage, format modules, cluster-wide locks, request flow and access checks."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Architecture

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository written in Go. Each node is one static
binary with the web portal built in; PostgreSQL holds all metadata and coordination, and an object store (Azure
Blob, S3-compatible or a filesystem) holds the content, addressed by sha256. Nodes are stateless and identical, so
any number of them can run behind a load balancer.

This page is a map of how Stashyard is built: the parts, what a request goes through, where data lives, how nodes
coordinate and how access is checked. The reasons behind each choice are in the
[architecture decision records](adr/README.md), and running several nodes is covered in
[High availability](ha.md); this page links to them rather than repeating them.

## Components

```text
        clients (docker, npm, mvn, pip, ...)  portal (/ui/)  CLI and scripts (/api/v1)
                              \                    |                /
                                       HTTP load balancer
                           /                    |                    \
            +--------------------- node (one Go binary, stateless) ---------------------+
            |  auth: API keys, sessions, OIDC, SAML, GitHub, LDAP  ->  permission check  |
            |  format handlers (/<format>/<repository>/..., /v2/ for OCI)  REST API      |
            |  vulnerability gate        remote fetcher (retries, resume, single-flight) |
            |  job workers (feeds, cleanup, GC, ...); export and webhook workers         |
            |  optional disk cache of hot blobs                                          |
            +-----------------------------------------------------------------------------+
                         |                                            |
          PostgreSQL: metadata, users, permissions,     object store: blob content by sha256
          advisories, jobs, outboxes, locks,             (Azure Blob, S3-compatible,
          LISTEN/NOTIFY                                  or a shared filesystem)
                                                                      |
                           upstream registries (remote repositories), export targets, webhook receivers
```

- **One binary** ([ADR 0003](adr/0003-go-backend-single-binary.md)): `stashyard serve` runs a node, with the
  [web portal](portal.md) built in ([ADR 0014](adr/0014-web-portal.md)); the same binary is the
  [command line](cli.md) for the [REST API](api.md).
- **Nodes are stateless and identical** ([ADR 0004](adr/0004-postgres-source-of-truth-stateless-nodes.md)): any
  node answers any request and runs any background job. Nodes never talk to each other; everything they share goes
  through PostgreSQL and the object store.
- **PostgreSQL** holds every piece of metadata and coordination: repositories, artifacts (a path in a repository
  pointing at a blob), users, groups and permission targets, API keys, advisories and scan results, the job queue,
  the export and webhook outboxes, the audit log. Its schema is applied by a built-in migration runner
  ([ADR 0008](adr/0008-own-migration-runner.md)).
- **The object store** holds content only, addressed by its sha256 ([ADR 0005](adr/0005-content-addressed-blob-storage.md)).

## Request flow

Each format mounts its routes under `/<format>/<repository>/`, plus any paths its clients insist on (the OCI
registry's `/v2/`). A request is authenticated, its repository looked up, and the action (read, deploy, ...)
checked against the caller's permissions on that repository and path, before the format handler does anything.
How it is then served depends on the repository's kind ([repository model](requirements.md#3-repository-model-like-artifactory)):

- **Local** (hosted): uploads stream to the object store and are committed as described under
  [Storage](#storage); downloads are looked up in PostgreSQL and streamed from the object store. Whether an upload
  may replace what a path already holds is decided by the repository's
  [overwrite rules](how-to/overwrite-rules.md) (the first matching path or tag pattern), then `allowOverwrite`.
- **Remote** (caching proxy): a file already cached is served like a local one. A miss is fetched from the
  upstream once, however many clients and nodes ask for it at the same moment: within a node by an in-process
  single-flight, across nodes by an advisory lock keyed by the file
  ([ADR 0006](adr/0006-postgres-job-queue-and-locks.md)). The node holding the lock downloads it (with retries,
  backoff, range resume and stall detection), checks it against the checksum the upstream publishes where it
  publishes one, stores it like an upload, and every waiting client is served the stored copy. Metadata documents
  (package indexes, tag lists) are cached with a TTL; upstream error and rate-limit pages are never cached.
- **Virtual** (aggregate): the request is tried on the members in order, skipping members the caller may not
  read, and the first that has the file serves it. Metadata documents are merged across the members by the
  format.

Before an artifact is streamed, the [vulnerability gate](vulnerabilities.md) checks it against the policy of the
repository the client asked for (for a virtual repository, the virtual repository's own policy). A blocked
download gets `403` with the reason; if the check cannot be made, the gate fails closed with `503`.

## Storage

- **PostgreSQL is the source of truth.** An upload streams to the object store under a temporary key while its
  sha256 is computed, moves to its content-addressed key, and its artifact rows are inserted in one transaction.
  The commit is the moment the upload exists, on every node.
- **Content-addressed blobs** are stored once however many repositories and paths refer to them. Blob garbage
  collection deletes a blob only after nothing has referenced it for a grace period, so uploads in flight and
  multi-step pushes are never collected ([ADR 0005](adr/0005-content-addressed-blob-storage.md)).
- **SHA-1 and MD5** of each blob are computed with its sha256 and recorded for clients that verify with them, such as
  the JFrog CLI ([ADR 0020](adr/0020-artifactory-api.md)); the artifact details report them as `sha1` and `md5`.
  Content is still identified by sha256 only. Blobs stored before these were recorded get them from the
  `blob.checksums` job, which reads each such blob once (verifying its sha256), on one node at a time, at a capped
  rate, until none is left.
- **Object stores**: Azure Blob, any S3-compatible store, or a filesystem every node mounts
  ([Configuration](configuration.md)). The S3 driver is tested against Garage
  ([ADR 0009](adr/0009-s3-tests-against-garage.md)).
- **Per-node disk cache** (optional): a size-capped, least-recently-used cache of hot blobs on local disk in front
  of the object store. Blobs are immutable, so a cached copy never goes stale; a blob is cached only after a full
  read whose sha256 and size matched ([Blob disk cache](configuration.md#blob-disk-cache)).
- **Usage and quotas** are counted per repository as artifacts change
  ([Storage usage and quotas](how-to/storage-quotas.md)).

## Coordination

All coordination goes through PostgreSQL ([ADR 0006](adr/0006-postgres-job-queue-and-locks.md); the details,
failure modes and database failover are in [High availability](ha.md#how-nodes-coordinate)):

- **LISTEN/NOTIFY** tells every node to drop cached entries (repository settings, users and permissions, policies)
  when the transaction that changed them commits. Correctness never depends on a notification arriving: entries
  also expire, and a node whose listener reconnects empties its caches.
- **Advisory locks** serialize work that must not run twice at once: a cold remote download, a repository's
  cleanup run, read-modify-write of format metadata, migrations. Locks are only taken on a writable server. Work
  under a lock either runs on the lock's own database session or is **fenced**: its transactions check that the
  lock's session still lives before they commit, so a node that lost its lock cannot overwrite the work of the
  node that took it ([Database failover](ha.md#database-failover)).
- **Jobs** (advisory feed refreshes and the re-evaluation of stored artifacts after them, scheduled cleanup, blob
  garbage collection, LDAP synchronization, key expiry reminders) are rows that any node claims with
  `FOR UPDATE SKIP LOCKED` under a lease it extends while working; a node that dies stops extending, and another
  claims the job again. Handlers are idempotent.
- **Outboxes** for [export targets](how-to/export-targets.md) and [webhooks](how-to/webhooks.md): the transaction
  that commits a change also inserts one row per export target or webhook that wants it, so a committed change is
  never left unexported or unannounced, whatever happens to the node next. Workers claim the rows the same way as
  jobs, retry with backoff, and keep failed rows for inspection and retry ([ADR 0016](adr/0016-export-outbox.md)).

## Security model

- **Identity** ([ADR 0011](adr/0011-identity-and-access.md)): local users (bcrypt passwords), single sign-on
  (OpenID Connect, SAML 2.0, GitHub) and LDAP/Active Directory; [service accounts](how-to/service-accounts.md) for
  software; API keys with expiry, stored only as hashes; keyless CI, which exchanges a CI job's OIDC token for a
  short-lived service account key ([Keyless CI](configuration.md#keyless-ci)).
- **Authorization**: groups and permission targets grant actions (`read`, `annotate`, `deploy`, `delete`,
  `manage`, `scan-exception`) on repositories and paths; a key can be narrowed further to some repositories or to
  read-only. Every check is made in the server, on every request, the same way for the portal, the API and the
  package clients. Repositories are private unless anonymous read is turned on. Changes to identities and access
  are in the audit log.
- **The vulnerability gate** ([ADR 0012](adr/0012-vulnerability-gate.md), [Vulnerability gate](vulnerabilities.md))
  matches package coordinates against OSV advisories imported into PostgreSQL, scans container images (and,
  optionally, package archives) with Trivy, and applies each repository's policy, exceptions and the
  known-malicious-package rule at download time.
- **Secrets**: credentials Stashyard stores (upstream passwords, export target secrets, webhook signing secrets,
  SSO refresh tokens, apk signing keys) are encrypted with envelope encryption: each value has its own data key,
  wrapped by the master key `secrets.key`, and names that key by its ID. The master key can be rotated without
  downtime: `secrets.previousKeys` still open values wrapped with older keys, `stashyard admin rewrap` re-wraps
  every stored value under the current key, and the `stashyard_secrets_on_old_keys` and
  `stashyard_secrets_unreadable` metrics show when an old key can be removed. Keys that are derived rather than
  stored (apt and rpm signing keys, sign-in state, short-lived tokens) come from a separate derivation key, so they
  survive a rotation ([Rotating the master key](how-to/rotate-master-key.md)). Configuration secrets can come from
  files, the environment or Azure Key Vault ([Secrets in Azure Key Vault](configuration.md#secrets-in-azure-key-vault)).
- **Denial-of-service protection** ([configuration](configuration.md#denial-of-service-protection)): each node
  bounds what clients can take from it without bounding how large a transfer may be. Connections have header and
  idle timeouts and a cap on how many are open; a client must keep its upload or download moving at a minimum rate
  while the server waits on it; failed password sign-ins are limited per client address, and the password checks
  running at once (bcrypt, LDAP binds) are capped, while API keys stay unaffected; path patterns match in linear
  time; an upstream that sends too slowly is abandoned and resumed; request bodies and archives are size-capped. A
  request rate per address and a cap on requests in flight are available, off by default.

## Format registration

Each format is a self-contained package, `internal/formats/<name>`, and is enabled by one line in
`internal/formats/all/all.go` ([ADR 0007](adr/0007-format-module-interface.md)). A format implements
`format.Format` (its name and HTTP handler) and receives the shared services through `format.Services`: the
artifact store and upload protocol, repository settings, authorization, the vulnerability gate, single-flight
remote fetching, cache invalidation and audit logging. It never touches SQL or a storage driver directly.

A format also registers, at start-up, what the shared parts need to know about it, so that neither the portal,
the vulnerability gate nor cleanup lists formats:

- its portal "Set me up" snippets and upload plan;
- the package URL types it produces and their OSV ecosystems, with each ecosystem's version ordering;
- the file name suffixes of its package archives that the gate may content-scan;
- how cleanup groups the versions of its packages, and any files cleanup must never delete (generated metadata).

A test fails when a format lacks any of these. Each format also ships a client setup page under
[Formats](formats/generic.md) and real-client tests; see [CONTRIBUTING.md](https://github.com/InfiniteDepo/stashyard/blob/main/CONTRIBUTING.md)
for how to add one.
