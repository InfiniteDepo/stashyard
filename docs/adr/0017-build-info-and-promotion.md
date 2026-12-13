# 0017. Build info and promotion on the release pin

- Status: accepted
- Date: 2026-12-13

## Context

CI pipelines want to record what a build produced and consumed (its artifacts, dependencies, commit and CI run) and
to promote a build's artifacts between stages, such as dev to QA to production, with an audit trail: Artifactory's
build info and promotion, Nexus staging (issue #48). Virtual repository releases (ADR 0013, `internal/release`)
already pin artifacts to their content and protect them from cleanup, deletion, overwrites and garbage collection,
with a lock order that keeps them from deadlocking with cleanup. Builds should reuse that rather than add a second
protection mechanism.

## Decision

- **Builds are global records**, named by a build name and number (`app` #142), not owned by a repository: a build
  may produce artifacts in several repositories. A build holds its descriptive fields (VCS revision and URL, CI run
  URL, start and finish times, string properties), the artifacts it produced and the dependencies it consumed.
- **Produced artifacts are pinned like a release's.** Each is identified by repository, path and sha256 digest; the
  digest the CI job sends must match the stored content. The pin increments the same `artifacts.release_refs`
  counter, so every existing check (artifact delete and overwrite, cleanup's delete batches, repository delete)
  protects build artifacts without change. The GC keeps blobs referenced from `build_artifacts`. Cleanup previews
  name the protection `build` when no release also pins the artifact.
- **Dependencies are a record only**, as the CI job reports them (repository optional, path, digest). They are not
  checked or protected: pinning every dependency of every build would keep remote caches forever.
- **Open, then closed.** A build may be recorded open and added to (by its creator or an administrator), or closed
  at once. Once closed its record no longer changes; only promotion may change where its artifacts are. Only closed
  builds can be promoted.
- **Promotion copies or moves** the artifacts, at the same paths, to a local repository of the same format. A copy
  links the blob (no bytes are copied) with the source's content type, metadata and package coordinates; the
  build keeps pinning the originals. A move also deletes the sources and moves the build's pins to the copies; it
  refuses artifacts under legal hold or referenced by anything else. Copies go through the artifact store like
  uploads, so the target's storage quota, export targets and webhooks see them. Each promotion records a status (`staged`,
  `released`, any name), mode, comment, user and time; the build's status is its latest promotion's.
- **All or nothing, idempotent.** Every source must still hold the digest the build recorded and every existing
  target path the same content, or nothing is written (409). Promoting again with the same target, status and mode
  records nothing new and changes nothing, except restoring copies deleted since.
- **Lock order.** The build row, then the blobs involved (in digest order, with the lock an upload takes, `FOR NO
  KEY UPDATE`, which does not block the key-share locks of rows referencing them, such as cleanup's trash entries),
  then the repositories (`FOR SHARE`, as releases do), then artifact rows by repository and path, the order
  releases and cleanup lock them in. Uploads lock a blob before its artifact row, so blobs come before rows.
- **Permissions** follow the artifacts: recording or adding needs deploy on each artifact (its deployer may pin
  it), reading needs read on each, promotion needs deploy on the target paths and, for a move, delete on the
  sources, and deleting a build (which lifts its protection) needs manage on each artifact, as a release does.
  Keyless CI keys work like any other key.

## Consequences

A deployer can protect artifacts they may deploy to until someone with manage deletes the build; that is the price
of build info that cannot be silently broken by cleanup. Promotion is a file-level copy: formats whose clients read
indexes the server builds from stored artifacts see promoted files like uploads, but server-maintained metadata
cannot be pinned by a build, as it cannot by a release. The portal has no build view yet; the API and CLI
(`stashyard build`) cover it.
