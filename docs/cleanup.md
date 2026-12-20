---
title: "Cleanup and retention"
description: "Stashyard cleanup policies: path rules by age, last download and count, dry-run previews, trash with restore, legal holds and tag-based image cleanup per repo."
---
# Cleanup and retention

Every local repository, and every remote repository's cache, can clean itself up on a schedule. You describe what
to keep and what to remove with ordered path rules; Stashyard previews exactly what a run would delete, keeps
deleted artifacts in a trash for a while so they can be restored, and records every delete in the audit log with
the rule that caused it.

## A policy

The policy is the repository's `cleanup` field, set through the API or [config as code](config-as-code.md):

```yaml
repositories:
  - name: libs-local
    format: generic
    kind: local
    cleanup:
      enabled: true                 # run on the schedule (previews and manual runs work either way)
      schedule: {at: "02:00", every: 1d}   # UTC; runs at 02:00 plus whole multiples of every (default daily 02:00)
      trash: {enabled: true, retention: 14d}
      rules:                        # the first rule whose paths match an artifact decides for it
        - name: releases
          paths: ["releases/**"]
          action: keep              # keep forever
        - name: old snapshots
          paths: ["snapshots/**", "feature/*/**"]
          action: cleanup
          olderThan: 30d
        - name: nightly builds
          paths: ["nightly/**"]
          action: cleanup
          keepLatest: 5
      default:                      # for paths no rule matches; unset means keep
        action: cleanup
        notDownloadedFor: 180d
```

Paths are patterns: `*` matches within a path segment, `**` across segments, `?` one character. `**` must be a
whole segment: write `releases/**/*.jar`, not `releases/**.jar` (which is refused, since it would match nothing).

### Criteria

A `cleanup` rule deletes the artifacts that meet **every** criterion it sets (at least one is required):

| Criterion | Matches |
| --- | --- |
| `olderThan: 30d` | uploaded (or last overwritten) longer ago than this |
| `notDownloadedFor: 90d` | not downloaded for this long, counted from the upload if never downloaded |
| `keepLatest: 3` | all but the 3 newest versions of each package among the artifacts the rule matches |
| `prereleaseOnly: true` | only pre-release and SNAPSHOT versions (`1.0.0-beta.1`, `2.0rc1`, `1.0-SNAPSHOT`, ...) |
| `maxSize: 10GiB` | the least recently used artifacts, until everything the rule matches fits in this size |

Durations take days (`30d`) or Go syntax (`12h`); sizes take a number of bytes or a unit (`500MB`, `10GiB`).

Versions come from the artifact's package coordinates (its [package URL](vulnerabilities.md)), ordered by the
ecosystem's own rules, so `1.10.0` is newer than `1.9.0`. Package formats record coordinates automatically; generic
files carry them only when uploaded with `X-Stashyard-Package`. Artifacts without coordinates are grouped by folder
for `keepLatest`, each file counting as a version and ordered by upload time, and never count as pre-releases.
Distribution packages (apt, apk, RPM) count as separate packages in each folder and architecture, so keeping
the newest versions in one distribution or architecture never deletes the only copy in another.

### Always protected

Whatever the rules say, a run never deletes:

- artifacts under a `keep` rule (or a `keep` default);
- artifacts under **legal hold** (`stashyard admin cleanup hold <repo> <path>`), which also cannot be deleted,
  overwritten, or have their repository deleted until released;
- artifacts referenced by a **virtual repository release** (see [below](#virtual-repository-releases)), which
  also cannot be deleted, overwritten, or have their repository deleted until every release naming them is deleted;
- artifacts a **build** produced (see [build info and promotion](how-to/builds.md)), protected the same way until
  the build is deleted, by hand or by [build retention](how-to/builds.md#build-retention) (the preview counts them
  as protected by `build`);
- the **newest version of every package**, unless the rule sets `allowDeleteLatest: true`. Without package
  coordinates, the newest file of each folder counts as its newest version, so a rule cannot empty a folder of
  builds;
- artifacts a format protects, such as image layers still used by a kept tag (see [container images](#container-images)).

An artifact that changed after the run planned its deletion (overwritten, put under hold, or added to a release or
a build) is skipped.

### Virtual repository releases

A **release** is a named, immutable set of artifacts served through a [virtual repository](configuration.md):
everything one version of a product ships, say, gathered from its local and remote members. Each artifact is pinned
to the member that stores it and to its content digest when the release is created. While the release exists:

- cleanup never deletes those artifacts (the preview counts them as protected by `virtualRelease`); in container
  image repositories a released tag or manifest also keeps every manifest and layer it reaches, like a `keep` tag;
- they cannot be deleted or overwritten with different content (`409 Conflict`); uploading the same content again
  is fine;
- neither the member repositories holding them nor the virtual repository can be deleted.

Deleting the release lifts the protection; an artifact in several releases stays protected until the last is
deleted. Releases are created and deleted through the API:

```sh
curl -X POST https://registry.example.org/api/v1/repositories/product/releases -H "Authorization: Bearer $KEY" \
  -d '{"name": "2.4.0", "description": "Product 2.4.0",
       "artifacts": [{"path": "app/2.4.0/app-2.4.0.jar"},
                     {"path": "cli/2.4.0/cli-linux-amd64.tgz", "repository": "tools-local"}]}'
curl https://registry.example.org/api/v1/repositories/product/releases            # list
curl https://registry.example.org/api/v1/repositories/product/releases/2.4.0      # the pinned artifacts
curl -X DELETE https://registry.example.org/api/v1/repositories/product/releases/2.4.0
```

A path is looked up in the members in the virtual repository's order (nested virtual repositories included), like a
download, unless `repository` names the member. A release holds up to 10,000 artifacts and is named with letters,
digits and `. _ + -`. Creating one needs `manage` on the whole virtual repository and on each artifact's path in its
member, as a legal hold does; listing needs `read` on the virtual repository, and deleting `manage` on it. Both are
in the audit log (`release.create`, `release.delete`).

Metadata the server generates or refreshes itself, such as a Maven `maven-metadata.xml` or a remote's cached
indexes, cannot be pinned (`400 Bad Request`): it changes as the repository does. A release's pins stay with the
member they were made in: removing that member from the virtual repository leaves the release, and its protection of
the member's artifacts, in place until the release is deleted. The blobs a release pins are also kept from garbage
collection while it exists.

## Preview, run, restore

```sh
stashyard admin cleanup preview libs-local            # what the next run deletes, by rule, and the space it frees
stashyard admin cleanup preview libs-local -f draft.json   # try a policy before saving it
stashyard admin cleanup run libs-local                # run now (through the job queue)
stashyard admin cleanup runs libs-local               # history: deleted, trashed, skipped, bytes, errors
stashyard admin cleanup trash list libs-local
stashyard admin cleanup trash restore libs-local -ids 41,42    # or -prefix snapshots/ or -all
stashyard admin cleanup trash purge libs-local        # empty the trash now
```

The space a preview reports counts only content nothing else uses: a file whose content also exists in another
repository frees nothing. With the trash on, the space is freed when the retention ends (expired entries are purged
hourly) and the garbage collector reclaims the content. A restored artifact counts as uploaded at the time of the
restore, so the age rule that deleted it does not delete it again at the next run. Restoring a path that exists
again is reported as a conflict and leaves the trash entry in place.

Previews, runs and the trash need the `manage` permission on the whole repository (a permission target without
path patterns), since they span every path; a legal hold needs `manage` on the artifact's path. Changing the policy is
part of the repository definition (admins). Run history is kept for 90 days; every delete stays in the audit log.

## Container images

In [Docker/OCI repositories](formats/docker.md) rules apply to **tags**, never to layers directly. A rule sees each
tag as `<image>/<tag>`, so image names act as folders: `team/**` covers every tag of every image under `team/`,
`keepLatest: 5` keeps the five newest tags of each image (by push time), and the newest tag of each image is
protected unless the rule sets `allowDeleteLatest`. Untagged manifests that nothing points at (pushed by digest, or
left behind when a tag moved) are seen as `<image>/_untagged/<digest>`, so a rule such as
`{paths: ["**/_untagged/*"], action: cleanup, olderThan: 7d, allowDeleteLatest: true}` removes them.

What a run deletes follows from the tags it deletes:

- a **manifest** goes when no remaining tag, index or kept referrer points at it; an index takes its platform
  manifests with it unless another kept index or tag uses them;
- **referrers** (signatures, SBOMs, attestations) go with their subject, and a kept referrer (a tagged signature)
  keeps its subject;
- a **layer** or config goes only when no remaining manifest of the image references it; layers no manifest
  references at all (an abandoned push) go after a day, when a cleanup rule covers the image;
- a `keep` tag protects everything it reaches, and so does a legal hold on a tag, manifest or layer.

A run deletes from the top down: tags first, then manifests (indexes before their platform manifests, referrers
before their subject), then layers. If a delete is skipped because the artifact changed since planning, everything
it references stays too, so nothing kept ever points at a missing manifest or layer.

The preview lists the tags, manifests and layers a run deletes; each tag's reason says how many manifests and blobs
go with it, and the space reported counts only the layers unique to the deleted tags (content another image or
repository still uses frees nothing). Restore an image from the trash with its folder (`-prefix team/app/`), so its
tags come back with their manifests and layers.

## Scheduling and clusters

Any node runs a due policy through the job queue, and only one run per repository happens at a time across the
cluster. Set `cleanup.enabled: false` (`STASHYARD_CLEANUP_ENABLED=false`) in the [configuration](configuration.md)
to pause every scheduled run, for example during maintenance; manual runs and trash expiry continue. A run missed
by more than one period (the cluster was down, or scheduling paused) is skipped, and the next one happens at its
usual time. Expired trash is purged hourly, with an audit entry per repository. The same dispatcher runs
[build retention](how-to/builds.md#build-retention), which deletes old builds and, if a rule asks, moves their
artifacts into the trash through the same conditional, batched deletes as a cleanup run.

Remote repositories use the same rules for their cache, for example evicting files not downloaded for 90 days.
Their trash is off by default (evicted files are fetched again on demand); turn it on with `trash.enabled`.
Virtual repositories store nothing of their own; set policies on their members.
