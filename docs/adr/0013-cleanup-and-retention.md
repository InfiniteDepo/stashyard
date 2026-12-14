---
title: "0013. Cleanup and retention: planned runs, a trash table and legal holds"
description: "ADR 0013: Stashyard cleanup runs are planned and previewed, deleted artifacts go to a trash table for restore, and legal holds always win over cleanup rules."
---
# 0013. Cleanup and retention: planned runs, a trash table and legal holds

- Status: accepted
- Date: 2026-12-11

## Context

Requirements §3.1 call for per-repository, path-based cleanup rules with several combinable criteria, protections
that always win, a schedule run once per repository across the cluster, a dry-run preview, soft delete with
restore, audited deletes, and safe interaction with blob garbage collection. Nodes are stateless (ADR 0004) and
background work runs on the Postgres job queue (ADR 0006).

## Decision

- **The policy is part of the repository definition** (`cleanup`), so it travels with the API, config as code and
  the repository cache, and is validated with it.
- **A run is plan, then delete.** One pure function turns the policy and the repository's artifacts into the list to
  delete, with the rule and reason for each. The preview shows that same plan, so what it lists is exactly what a
  run deletes at that moment; a draft policy can be previewed before it is saved.
- **Versions come from package coordinates.** "Keep the newest N" and newest-version protection use the artifact's
  package URL, ordered by the ecosystem's version rules (the comparers of the vulnerability gate). Without
  coordinates, files are grouped by folder and ordered by upload time, so generic repositories still get
  "keep the newest N builds" and keep the newest file of each folder. Versions that do not parse sort after those
  that do, so one odd version string cannot reorder a whole package by upload time.
- **Deletes are conditional and batched.** Each batch deletes only rows unchanged since planning (same update time
  and digest, not held), moves them to the trash and writes one audit entry per artifact, all in one statement and
  transaction.
- **One run per repository**: a job unique key keeps one queued or running job per repository, and the run holds a
  session advisory lock, so manual and scheduled runs on different nodes never overlap.
- **Scheduling** is a per-minute dispatcher job: a row per repository holds the next run time, and claiming a due run
  advances it in the same statement, so concurrent dispatchers enqueue it once. Times are UTC, aligned to `at`
  plus multiples of `every`.
- **The trash is a table** holding the full artifact row. Blob garbage collection treats a trash row as a reference
  (a `blob.ReferenceChecks` entry), and a restore locks the blob rows first, so it cannot race the collector.
  Expired entries are purged hourly; the collector then reclaims unreferenced content after its grace period.
- **Legal hold is a column on the artifact**, enforced by the artifact store for deletes and overwrites and by the
  repository store for repository deletes, not only by cleanup.
- **Formats can add protections** through a registry (`cleanup.RegisterProtector`), for references the rules cannot
  see, such as image layers shared with a kept tag.

## Consequences

- A run loads the repository's artifact list into memory to plan (about 200 bytes per artifact); very large
  repositories are a candidate for the performance work (requirements §12).
- A restored artifact counts as uploaded at restore time, so an age rule does not delete it again immediately.
- Deferred: Docker/OCI tag and manifest cleanup, layer reference counts and referrers land with the container image
  format, which will plan over tags and register a protector; "referenced by a virtual repository release" waits for
  release bundles; the portal pages and their Playwright test come with the portal (requirements §8); the Gherkin
  scenario ("snapshots older than 30 days are removed, releases are kept forever") is a Go test now and moves to
  Godog with the behaviour-test layer (requirements §13). Update: all of these have since landed: tag-based image
  cleanup in [0015](0015-container-registry.md), release protection, the portal's cleanup and trash pages with
  their Playwright test, and the scenario in `test/bdd/features/cleanup.feature`.
