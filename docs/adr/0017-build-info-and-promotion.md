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
  Text fields are plain text: control characters other than newlines and tabs (a property may hold a commit
  message) are refused (`400`), and the VCS and CI URLs must be `http` or
  `https` links, since clients render them as links.
- **Produced artifacts are pinned like a release's.** Each is identified by repository, path and sha256 digest; the
  digest the CI job sends must match the stored content. The pin increments the same `artifacts.release_refs`
  counter, so every existing check (artifact delete and overwrite, cleanup's delete batches, repository delete)
  protects build artifacts without change. The GC keeps blobs referenced from `build_artifacts`. Cleanup previews
  name the protection `build` when no release also pins the artifact.
- **Dependencies are a record only**, as the CI job reports them (repository optional, path, digest). They are not
  checked or protected: pinning every dependency of every build would keep remote caches forever.
- **Open, then closed.** A build may be recorded open and added to, or closed at once. Once closed its record no longer changes; only promotion may change where its artifacts are. Only closed
  builds can be promoted.
- **Promotion copies or moves** the artifacts, at the same paths, to a local repository of the same format. A copy
  links the blob (no bytes are copied) with the source's content type, metadata and package coordinates; the
  build keeps pinning the originals. A move also deletes the sources and moves the build's pins to the copies; it
  refuses artifacts under legal hold or referenced by anything else. Copies go through the artifact store like
  uploads, so the target's storage quota, export targets and webhooks see them; the artifact hook (replication,
  events) hears of them once the promotion has committed. Each promotion records a status (`staged`, `released`, any
  name), mode, comment, user and time. A build has a status per target, that target's latest promotion: `released`
  in `prod` says nothing about `qa`. Callers see the statuses and promotions of targets they may read only.
- **Generic repositories only, for now.** Promotion copies stored files and nothing else. For most formats that is
  not a promotion: an npm package's dist-tags and packument, a Docker image's tags and manifest lists, a Maven
  `maven-metadata.xml`, a Helm or Debian index live outside the files or are built by the server from them, so a
  copied file would be invisible to clients or inconsistent with the target's metadata. Promotion to any other
  format is refused (`400`) until it is implemented per format, rather than half-done.
- **Authorized against what runs.** The API authorizes a promotion against the build's artifacts as it read them,
  then passes that set to the store, which refuses (`409`) if the build pins anything else by the time it holds the
  build's lock: permissions are never checked against one set of artifacts and applied to another. Promotion always
  needs deploy on the target, even where the artifacts are already there.
- **All or nothing, idempotent.** Every source must still hold the digest the build recorded and every existing
  target path the same content, or nothing is written (409). Promoting again with the same target, status and mode
  records nothing new and changes nothing, except restoring copies deleted since.
- **Lock order.** The build row, then the blobs involved (in digest order, with the lock an upload takes, `FOR NO
  KEY UPDATE`, which does not block the key-share locks of rows referencing them, such as cleanup's trash entries),
  then the repositories (`FOR SHARE`, as releases do), then artifact rows by repository and path, the order
  releases and cleanup lock them in. Uploads lock a blob before its artifact row, so blobs come before rows.
- **Permissions** follow the artifacts: recording or adding needs deploy on each artifact (its deployer may pin
  it), reading needs read on each (path by path: a reader limited to some paths of a repository sees only builds
  whose artifacts are all on those paths), promotion needs deploy on the target and its paths and, for a move,
  delete on the sources, and deleting a build (which lifts its protection) needs manage on each artifact, as a
  release does. Keyless CI keys work like any other key.
- **Build numbers cannot be squatted.** Names and numbers are global, so a user could otherwise record `app` #143,
  pinning a file of a repository of their own, before the real pipeline does. Three rules keep that from blocking
  the pipeline:
  - a non-administrator's build must name at least one artifact they may deploy;
  - an open build may be added to or closed by its creator, an administrator, or anyone who may deploy every
    artifact it holds (another job of the same pipeline, with its own key);
  - recording a build whose number an **open** build holds **replaces** that build, in one transaction, if it
    pins nothing the caller may deploy and the caller's own request names artifacts they may deploy. The replaced
    build's pins are lifted, and the audit entry (`build.record`) names its creator. The replacement is authorized
    against the artifacts the caller saw, and refused (`409`) if the build changed or closed meanwhile.

  Otherwise recording answers `409`, naming who recorded the build and what to do: add to it, use another number, or
  ask its creator, an administrator, or someone with manage on its artifacts. Closed builds are never replaced, so a
  pipeline that records and closes in one call (the usual case) cannot be disturbed. The rule is symmetric: someone
  with no deploy on an open build's artifacts may also replace it. That costs a multi-stage pipeline its open build,
  visibly (its next `add` fails, and the audit log shows the replacement), and is the price of not needing an
  administrator to recover a squatted number; scoping numbers per creator or repository would avoid it but makes a
  build's name ambiguous across teams.

## Consequences

A deployer can protect artifacts they may deploy to until someone with manage deletes the build; that is the price
of build info that cannot be silently broken by cleanup. An open build can be replaced by someone with no deploy on its
artifacts (see above); pipelines that want no window record and close in one call. Promotion is a file-level copy and is therefore limited to
generic repositories; other formats need per-format promotion (tags, indexes, metadata), a follow-up. Server-maintained
metadata cannot be pinned by a build, as it cannot by a release. The portal has no build view yet; the API and CLI
(`stashyard build`) cover it.
