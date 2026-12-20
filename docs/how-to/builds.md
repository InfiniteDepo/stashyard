---
title: "Build info and promotion"
description: "Record what a CI build produced and consumed in Stashyard, then promote its artifacts to a release repository by copy or move, with an audit trail of each step."
---
# Build info and promotion

A CI job can record a **build**: what it produced, what it consumed, the commit it built and the run that built it.
Later, a release manager **promotes** the build: its artifacts are copied or moved to another repository (from
`dev` to `qa` to `prod`, say) and the promotion is recorded with a status such as `staged` or `released`. The API
reference is in [`api/openapi.yaml`](../api.md) (`/api/v1/builds`); the design is
[ADR 0017](../adr/0017-build-info-and-promotion.md).

## What a build records

| Field | |
| --- | --- |
| `name`, `number` | identify the build: `app` #`142`. Letters, digits and `. _ + -`, up to 128 characters. |
| `vcsRevision`, `vcsUrl` | the commit built and its repository (an `http` or `https` URL) |
| `ciUrl` | the CI run, an `http` or `https` URL |
| `startedAt`, `finishedAt` | RFC 3339 times; closing sets `finishedAt` to now if it is not set |
| `properties` | string keys and values, such as environment variables worth keeping (up to 256) |
| `artifacts` | what the build produced: `repository`, `path` and, optionally, `digest` (`sha256:<hex>`) |
| `dependencies` | what it consumed: `path`, `digest` and, if it came from Stashyard, `repository` |

**Produced artifacts are pinned.** Each must already be stored (upload it first); if the job sends a digest, the
stored content must match it (`409 Conflict` otherwise), so a build never records something other than what the
job uploaded. From then on, until the build is deleted, the artifact is protected like an artifact in a
[virtual repository release](../cleanup.md#virtual-repository-releases): cleanup keeps it, it cannot be deleted or
overwritten with other content, its repository cannot be deleted, and garbage collection keeps its blob. Metadata
the server maintains, such as `maven-metadata.xml`, cannot be pinned.

**Dependencies are recorded as reported**: neither checked nor protected.

Text fields are plain text: a value with a control character other than a newline or tab (a property may hold a
commit message) is refused with `400 Bad Request`. A build recorded by anyone but an administrator must name at
least one artifact, so build numbers cannot be reserved without publishing anything.

**If the number is taken.** Recording a build whose number exists answers `409 Conflict`, naming who recorded it and
what to do: add to it if you may (you recorded it, or may deploy all its artifacts), or use another number. An
existing build is never replaced. If someone took the number to block your pipeline, the audit log
(`build.record`) shows who; an administrator, or someone with manage on its artifacts, can delete their build.

A build is **open** until it is closed. While open, its creator, an administrator, or anyone who may deploy every
artifact it holds can add artifacts and dependencies, for example one call per pipeline stage, each with its own
key. Once **closed**, its record no longer changes, and only then
can it be promoted. Record and close in one call with `"close": true`.

## Record a build from CI

The job needs an API key, or a [keyless CI](../configuration.md#keyless-ci) key, with `deploy` on the paths it
publishes. With GitHub Actions and keyless CI:

```yaml
permissions:
  id-token: write   # lets the job request its OIDC token
steps:
  - name: Publish and record the build
    env:
      STASHYARD_URL: https://registry.example.org
    run: |
      set -euo pipefail
      oidc=$(curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$STASHYARD_URL" | jq -r .value)
      export STASHYARD_TOKEN=$(jq -n --arg t "$oidc" '{token: $t}' | curl -sSf -H 'Content-Type: application/json' \
        -d @- "$STASHYARD_URL/api/v1/auth/ci/token" | jq -r .token)
      dir=app/${{ github.run_number }}
      curl -sSf -T dist/app.tgz -H "Authorization: Bearer $STASHYARD_TOKEN" "$STASHYARD_URL/generic/dev/$dir/app.tgz"
      stashyard build record app ${{ github.run_number }} \
        -vcs-revision ${{ github.sha }} -vcs-url ${{ github.server_url }}/${{ github.repository }} \
        -ci-url ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }} \
        -artifact dev:$dir/app.tgz -property branch=${{ github.ref_name }} -close
```

The same with `curl`, sending digests and dependencies too:

```sh
curl -sf -X POST https://registry.example.org/api/v1/builds -H "Authorization: Bearer $STASHYARD_TOKEN" -d '{
  "name": "app", "number": "142", "vcsRevision": "9fceb02", "ciUrl": "https://ci.example.org/runs/142",
  "artifacts": [{"repository": "dev", "path": "app/142/app.tgz", "digest": "sha256:<sha256 of app.tgz>"}],
  "dependencies": [{"repository": "npm-remote", "path": "left-pad/-/left-pad-1.3.0.tgz", "digest": "sha256:<...>"}],
  "close": true}'
```

`stashyard build record -f build.yaml` reads any of these fields from a JSON or YAML file; the flags add to it.
For a pipeline with several stages, record the build open in the first, `stashyard build add app 142 -artifact
dev:...` in the others, and `stashyard build close app 142` at the end.

Pipelines that use the JFrog CLI can keep `jf rt build-publish` (and `setup-jfrog-cli`'s automatic publish): with
the [Artifactory-compatible API](../artifactory.md#build-info) on, it records the same closed build.

## Promote a build

```sh
stashyard build promote app 142 -target qa -status staged                   # copy to qa
stashyard build promote app 142 -target prod -status released -move -comment "CHG-1234"
stashyard build get app 142          # artifacts, dependencies, promotions, and the status in each target
stashyard build list -name app       # newest first; -limit N, and -before <next> for the next page
```

The target is a local **generic** repository; paths stay the same. Other formats are refused (`400`): promotion
copies files only, and an npm package's dist-tags, a Docker image's tags or a Maven repository's
`maven-metadata.xml` would not follow, so the copies would be invisible to clients or disagree with the target's
metadata. Per-format promotion is planned. The promoted files count toward
the target's [storage quota](storage-quotas.md) like uploads: a promotion that would take it over a hard limit is
refused as a whole (`413`).

- **Copy** links the stored content (no bytes are copied) with its content type, metadata and package
  coordinates. The build keeps pinning the originals; the copies are ordinary artifacts of the target, subject to
  its cleanup rules.
- **Move** copies, deletes the sources, and moves the build's pins to the copies, which are then protected. It
  refuses an artifact under legal hold or also referenced by a release or another build.

Before anything is written, every artifact must still hold the content the build recorded, and every path that
already exists in the target must hold the same content; otherwise nothing is promoted (`409 Conflict`). A build
that gains artifacts while a promotion is being authorized is not promoted either (`409`: try again). Promoting
again with the same target, status and mode changes nothing and records nothing (`200` instead of `201`), except
that copies deleted since are restored. Every promotion is in the audit log (`build.promote`), with the build's
other events (`build.record`, `build.add`, `build.close`, `build.delete`).

A build has a **status per target**: the status of its latest promotion there, in `statuses` (`{"qa": "staged",
"prod": "released"}`). Callers see the statuses and promotions of the targets they may read only.

## Permissions

Each build action needs a permission on the **build name** and, in addition, the permissions on the build's
artifacts that it always has ([ADR 0022](../adr/0022-build-permissions-and-retention.md)). Build names are granted
by permission targets with `builds` patterns:

```yaml
permissions:
  - name: app-builds
    builds: ["app-*"]                     # build names or patterns; ** for all
    grants:
      - {user: ci-publisher, actions: [deploy, annotate]}
      - {group: developers, actions: [read]}
      - {everyone: true, actions: [read]} # every signed-in user, never anonymous callers
```

| Action | On the build name | On the artifacts |
| --- | --- | --- |
| record a build | `deploy` | to be signed in, and `deploy` on each artifact's path (and see *If the number is taken*) |
| add to or close an open build | `deploy` | to be its creator or an administrator, or `deploy` on every artifact it holds (and `deploy` on added artifacts) |
| read or list builds | `read` | `read` on every artifact's path (a list shows only builds the caller may read) |
| promote | `annotate` | `read` on the artifacts, `deploy` on the target and their target paths; for a move, also `delete` on the sources |
| delete a build | `delete` | `manage` on each artifact; deleting lifts the protection |

`manage` on a build name implies every action, and every action implies `read`. Administrators may do everything.
A read-only API key may only read builds; a key's repository scope does not limit build names.

A build whose name the caller may not read answers exactly as a missing one does: `404` by name, and left out of
lists. Recording under a name the caller may not deploy answers `403`, whether or not that number exists.

**Upgrading.** Migration 26 adds the target `default-builds`, which grants every signed-in user `read`, `deploy`,
`annotate` and `delete` on all build names (`**`), so builds work as before, under the artifact rules alone.
Narrow it to control who may publish under which names, for example by replacing `**` with the names everyone may
use and adding targets for each pipeline's names; delete it once other targets cover your builds. If a permission
target named `default-builds` already exists, the upgrade stops with an error saying so, before changing anything:
rename that target (`stashyard admin permissions`), then start the new release again. Anonymous
callers can no longer read builds, even when all of a build's artifacts are in repositories with anonymous read.

## Build retention

Builds never expire on their own, and the artifacts they produced stay protected from
[cleanup](../cleanup.md) until the build is deleted. **Build retention** deletes old builds by global rules on
build names, like a repository's cleanup policy deletes old artifacts
([ADR 0022](../adr/0022-build-permissions-and-retention.md)). It is the `buildRetention`
[setting](../configuration.md#settings-changed-at-run-time), which only administrators can see and change, with the
API or [config as code](../config-as-code.md); there is none until one is saved:

```yaml
settings:
  buildRetention:
    schedule: {every: 24h, at: "03:00"}  # UTC; the default is daily at 02:00
    rules:                               # the first rule matching a build's name decides; no match keeps it
      - builds: ["release-*"]
        action: keep
      - name: nightlies                  # optional; names the rule in the preview, audit log and trash
        builds: ["nightly-*", "app-*"]   # build names or patterns, as in permission targets
        olderThan: 30d                   # closed this long ago (recorded, if still open)
        keepLatest: 10                   # never the 10 most recently recorded builds of each name
        exclude:
          promotionStatus: [released]    # its latest promotion to any target has one of these statuses
          properties: {retain: "true"}   # it carries one of these properties with this value
          open: true                     # the default: open builds are kept
        deleteArtifacts: false
```

```sh
curl -X PUT -H "Authorization: Bearer $KEY" https://registry.example.org/api/v1/system/settings/buildRetention \
  -d '{"rules":[{"builds":["nightly-*"],"keepLatest":10,"deleteArtifacts":true}]}'
```

A rule's `action` is `delete` (the default) or `keep`. A delete rule deletes the builds that meet every criterion it
sets, and must set `olderThan` or `keepLatest`, so no rule deletes every build of a name; a keep rule takes no
criteria. An exclusion keeps a build the rule selected. Ages are measured by the server's clock: from when the build
was closed, or recorded if it is still open. The `finishedAt` a client reports is not used.

**Artifacts.** Deleting a build lifts its protection of its artifacts. With `deleteArtifacts: false` (the default),
each repository's own [cleanup policy](../cleanup.md) decides about them later. With `deleteArtifacts: true`, the
run also moves each artifact the build produced to its repository's [trash](../cleanup.md#preview-run-restore),
for the repository's trash retention (14 days by default, even where the repository's trash is off). Only the
build's own uploads count as produced: artifacts uploaded by whoever recorded the build, at most a day before
recording it. Anything else the build lists stays (`notProduced`). An artifact the build produced also stays if it is
still pinned by another build or a virtual repository release (`pinned`), is under legal hold (`legalHold`), is
under a `keep` rule of its repository's cleanup policy, or a `keep` default (`keepRule`), or is in a replica
(`replica`). Restore and the trash purge work as for cleanup.

**Preview.** `GET /api/v1/build-retention/preview` shows what the next run would delete: the builds with the rule
and reason for each, the builds excluded or kept by reason, and the artifacts it would move to the trash or keep.
`POST` the same path with a draft setting in the body to preview it without saving it.

```sh
curl -X POST -H "Authorization: Bearer $KEY" https://registry.example.org/api/v1/build-retention/preview \
  -d '{"rules":[{"builds":["**"],"olderThan":"90d"}]}'
```

**Runs.** A run deletes the builds as planned, each only if it is unchanged since planning (not closed, added to or
promoted meanwhile; such a build is skipped until the next run), then their artifacts as above. It runs as the
system, not limited by anyone's build permissions. Each deleted build is audited as `build.delete` and each
artifact as `artifact.cleanup` (its rule reads `buildRetention: <rule>`), with the actor `system:build-retention`,
and the run as `buildRetention.run`. Runs are scheduled like [cleanup's](../cleanup.md#scheduling-and-clusters):
by the same dispatcher, paused with it by `cleanup.enabled: false`, one at a time across the cluster, and a run
missed by more than a period is skipped. `GET /api/v1/build-retention/runs` lists recent runs: the builds deleted,
the artifacts trashed, and those skipped because they changed meanwhile. Run history is kept for 90 days, like
cleanup's.

## Limits

A build holds up to 10,000 artifacts and 10,000 dependencies; a request body may be 16 MiB. A listing request reads
a bounded amount: when it has read enough builds or artifacts to decide what the caller may see, it ends the page
early, possibly with fewer builds than `limit` or none, and sets `next`; keep following `next` until it is absent. The portal does not
show builds yet: use the API or the CLI.
