---
title: "0022. Build-name permissions, then build retention"
description: "ADR 0022: permission targets gain build-name patterns that gate every build action; old builds are deleted by global retention rules on the cleanup machinery."
---
# 0022. Build-name permissions, then build retention

- Status: accepted
- Date: 2026-12-19
- Amends: [0011](0011-identity-and-access.md), [0017](0017-build-info-and-promotion.md)

## Context

Builds ([ADR 0017](0017-build-info-and-promotion.md)) never expire, and the artifacts they produced stay protected
from cleanup until the build is deleted, which is manual. Issue #146 asks for build retention, like Artifactory's
"discard old builds". Retention rules match build names, but today anyone who may deploy somewhere may record a
build under any name, so a rule could act on builds of the wrong pipeline. Build names therefore need permissions
first (phase 1), then retention (phase 2).

## Decision

### Phase 1: build-name permissions

- **Permission targets ([ADR 0011](0011-identity-and-access.md)) gain `builds`**, a list of build-name patterns
  (`app-*`, `team-a/**`, `**`), matched with the same `pathmatch` rules as repository patterns. A target may list
  repositories, builds or both; its grants apply to each independently. An empty `builds` covers no build.
- **Build actions reuse the existing action names**, with the existing implications (manage implies every action,
  every action implies read):

  | Action | Allows on matching build names |
  | --- | --- |
  | `read` | get and list builds |
  | `deploy` | record a build, add to it, close it |
  | `annotate` | promote it |
  | `delete` | delete it |
  | `manage` | all of the above |

- **Build permission is checked in addition to today's artifact rules**, never instead of them: recording still
  needs deploy on each artifact, reading still needs read on each, promotion still needs deploy on the target, and
  deleting still needs manage on each artifact. The Artifactory-compatible `PUT /artifactory/api/build` needs
  `deploy` on the name like `POST /api/v1/builds`. Administrators may do everything, as today.
- **Hidden equals missing.** A build whose name the caller may not read answers exactly like a missing one: `404`
  by name and number, absent from lists, and with the same work done either way. By name, the check runs in memory
  before the lookup, so a hidden name does no lookup at all, whether or not the build exists (`readableBuild`). In
  lists it is one more constant in-memory step per build (`buildLister`), and a list filtered by a hidden name
  answers empty without a lookup. `/artifactory/` only publishes builds (`PUT api/build`), which checks `deploy`
  on the name as the native API does. Recording a name the caller may not deploy answers `403` before any lookup,
  so it says nothing about which numbers exist; with `deploy`, the caller may read the name, so the existing `409`
  for a taken number reveals nothing new.
- **API keys.** A read-only key gets at most `read` on build names. A key's repository scope does not limit build
  names (they are not repositories); its owner's build permissions apply.
- **Migration.** A migration creates the target `default-builds` with `builds: ["**"]`, no repositories, and a
  grant of `read`, `deploy`, `annotate` and `delete` to every signed-in user, so existing installs behave as today
  (promotion and deletion, like recording, needed only the artifact rules). Administrators narrow or delete it. A grant gains a third subject, `everyone: true` (any signed-in user, never anonymous), next to
  `user` and `group`; exactly one of the three is set. The upgrade notes say so. A fresh install gets the same
  target, so new and upgraded installs match.
- **Where it is set:** the permission target API, config as code (`builds:` on a target) and
  `stashyard admin permissions`. The Terraform notes in #42 list the new field.
- **Tests:** a matrix test (each action allowed and denied, by pattern, for record, add, close, promote, get, list,
  delete and `api/build`) and hidden-equals-missing checks by name and in lists.

### Phase 2: build retention

- **A global `buildRetention` setting** (builds are global), in the API and config as code, admins only:

  ```yaml
  buildRetention:
    schedule: { every: 24h, at: "03:00" }
    rules:                         # first matching rule decides; no match keeps the build
      - builds: ["release-*"]
        action: keep
      - builds: ["nightly-*", "app-*"]
        olderThan: 30d             # by finish time, or record time when open
        keepLatest: 10             # never the N newest of each build name
        exclude:
          promotionStatus: [released]
          properties: { retain: "true" }
          open: true               # the default: open builds are kept
        deleteArtifacts: false
  ```

  A build is removed when it meets every criterion its rule sets. `keepLatest` orders the builds of each name by
  record time. A delete rule must set `olderThan` or `keepLatest`, so no rule deletes every build of a name.
- **Exclusions** keep a build whose latest promotion in any target has one of the listed statuses, which carries
  one of the listed properties, or which is open (unless `open: false`).
- **Artifacts.** Deleting a build always lifts its pins. With `deleteArtifacts: true`, the run then deletes each
  artifact the build produced, unless it is still pinned (by another build or a virtual repository release), under
  legal hold, or under a `keep` rule of its repository's cleanup policy. With `false`, each repository's own
  cleanup policy decides later.
- **Reuse of the cleanup machinery** ([ADR 0013](0013-cleanup-and-retention.md)):
  - a pure planning function turns the rules and the builds into the list to delete, with the rule and reason for
    each; the preview (`POST /api/v1/build-retention/preview`, admins only, accepts a draft) shows that same plan,
    builds and artifacts;
  - deletes are conditional on the build being unchanged since planning, and artifacts go through cleanup's
    batched delete into the trash, so restore and the trash purge work unchanged;
  - an audit entry per deleted build (`build.delete`, actor `system`) and per artifact, as cleanup writes;
  - one run at a time through a job unique key and an advisory lock, scheduled by the cleanup dispatcher's
    `every`/`at` logic;
  - run history in a `build_retention_runs` table shaped like `cleanup_runs`, without a repository.
- **Runs as the system.** A run is not limited by anyone's build permissions; phase 1 makes the names it matches
  trustworthy.
- **Tests:** unit tests for rule matching, `keepLatest`, and each exclusion; integration tests for the hand-off to
  repository cleanup, a `released` build kept, and trash and restore of deleted artifacts.

## Rollout

One PR at a time, each merged before the next starts:

1. This ADR.
2. Build-name permissions: the target model, migration and default target, the checks on every build action
   (including `/artifactory/api/build`), hidden-equals-missing, the matrix test and docs. May split into (2a) model
   and checks, (2b) config as code and CLI.
3. Build retention: settings, planning, run, preview, schedule, trash and audit reuse, run history, tests and docs
   (`docs/how-to/builds.md`, `docs/cleanup.md`, config-as-code reference).

## Consequences

- Upgrades are unchanged in behaviour until an administrator narrows `default-builds`, except that anonymous
  callers no longer read builds (`everyone` covers signed-in users only). Until then build names stay
  first come, first served, as in ADR 0017.
- Each build request costs one more in-memory policy check; lists check each name once per page.
- Retention can delete artifacts, but only through the trash and only where nothing else protects them.
- Out of scope: a portal page for builds, and JFrog `api/build/retention` compatibility.
