---
title: "0016. Export targets through a transactional outbox"
description: "ADR 0016: Stashyard copies uploads to Azure Blob and S3 export targets through a transactional outbox, so no upload is lost or exported twice when nodes die."
---
# 0016. Export targets through a transactional outbox

- Status: accepted
- Date: 2026-12-12

## Context

Generic local repositories can copy every uploaded file to Azure Blob containers and S3 buckets (export targets,
docs/how-to/export-targets.md). Several nodes share one PostgreSQL (ADR 0004), any of them can die at any moment,
and an upload must never be visible in Stashyard while its copy is silently lost. Copies must be complete and
verified (requirements §1.2), streamed with bounded memory (§12), and happen at least once per change, normally
once, not once per node.

## Decision

- **Outbox.** The artifact store calls a hook inside the transaction that commits an upload, overwrite or
  deletion. The hook inserts one `export_outbox` row per matching target, read from the repository's stored
  configuration in the same SQL statement. The change and its exports commit or roll back together.
- **Workers.** Every node runs export workers that claim the oldest due row with `FOR UPDATE SKIP LOCKED` under a
  lease extended by a heartbeat, the job queue's pattern (ADR 0006), in a table of their own so that failed rows can
  be listed and retried per repository. A row is deleted when its export succeeds; after its last attempt it is
  marked failed and kept, with its content (a blob GC reference), until retried. Retries back off exponentially with
  jitter; errors that retrying cannot fix (refused credentials, a missing bucket) fail at once.
- **Order.** A row is claimed only when no older unfinished row exists for the same repository, target and path, so
  the changes of one file reach a target in order; a row with a newer one behind it is skipped. Before writing, a
  worker also checks the row against the artifact now at the path (the same digest, or none for a deletion) and
  skips it otherwise: a failed row retried after a newer change was exported and deleted must not undo it.
- **Leases.** The heartbeat extends the lease every third of `exports.lease`. A worker stops its export when the
  row is no longer its own, and also when it has not renewed the lease for a whole lease (it cannot reach the
  database), since another node may have taken the row over by then.
- **Other changes.** Cleanup deletions and trash restores call the same hook in their transactions.
- **Errors.** Errors are stored, logged and returned by the API only after URL queries are removed from them: a SAS
  token travels in the container URL's query, which a failed request's error repeats.
- **Verification.** Content streams from the blob store in 8 MiB parts. Each request carries a checksum the service
  verifies (S3 `x-amz-checksum-sha256`, Azure `Content-MD5`), and the whole content must match its sha256 before the
  object is completed (single request, `CompleteMultipartUpload` or `Put Block List`). The sha256 is stored as
  object metadata.
- **Clients.** The S3 and Azure clients come from the storage drivers' constructors; secrets are sealed with the
  secret box like upstream passwords and never returned.

## Consequences

Delivery is at least once per change, idempotent by path and digest: a node that loses its lease mid-copy may
write the same content to the same key twice, which leaves the same object. Every upload to a repository costs one extra
`INSERT ... SELECT` in its transaction, which inserts nothing for repositories without targets. Files present
before a target was added are not backfilled.
