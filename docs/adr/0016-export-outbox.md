# 0016. Export targets through a transactional outbox

- Status: accepted
- Date: 2026-12-12

## Context

Generic local repositories can copy every uploaded file to Azure Blob containers and S3 buckets (export targets,
docs/how-to/export-targets.md). Several nodes share one PostgreSQL (ADR 0004), any of them can die at any moment,
and an upload must never be visible in Stashyard while its copy is silently lost. Copies must be complete and
verified (requirements §1.2), streamed with bounded memory (§12), and happen once per change, not once per node.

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
  the changes of one file reach a target in order; a row with a newer one behind it is skipped.
- **Verification.** Content streams from the blob store in 8 MiB parts. Each request carries a checksum the service
  verifies (S3 `x-amz-checksum-sha256`, Azure `Content-MD5`), and the whole content must match its sha256 before the
  object is completed (single request, `CompleteMultipartUpload` or `Put Block List`). The sha256 is stored as
  object metadata.
- **Clients.** The S3 and Azure clients come from the storage drivers' constructors; secrets are sealed with the
  secret box like upstream passwords and never returned.

## Consequences

A file is exported at least once per change and, without lease loss, exactly once; a node that loses its lease
mid-copy may write the same content twice, which is harmless. Every upload to a repository costs one extra
`INSERT ... SELECT` in its transaction, which inserts nothing for repositories without targets. Files present
before a target was added are not backfilled, and cleanup's trash moves are not exported.
