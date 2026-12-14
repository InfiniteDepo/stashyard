---
title: "0008. A small built-in migration runner"
description: "ADR 0008: Stashyard applies its PostgreSQL schema with a small built-in migration runner: embedded SQL, an advisory lock and one transaction per migration."
---
# 0008. A small built-in migration runner

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §2 suggests golang-migrate or goose, run under an advisory lock so rolling upgrades are safe. We need
exactly four things: embedded SQL files, an advisory lock around the whole run, one transaction per migration, and
tolerance of a schema that is ahead of the binary (an older node still running during a rolling upgrade).

## Decision

Use a ~150-line runner in `internal/db/migrate.go` instead of a dependency. Migrations are
`internal/db/migrations/NNNN_name.up.sql` / `.down.sql`, numbered 1..n without gaps, both files required. The
runner holds a session advisory lock for the whole run, applies each pending migration and its
`schema_migrations` row in one transaction, and logs a warning (not an error) when the schema is newer than the
binary. `stashyard migrate [up | down <version> | status]` exposes it; nodes also migrate at startup unless
`database.autoMigrate` is false.

Migrations must be expand/contract: a release's schema must keep working for the previous minor release.

## Consequences

No dependency to track. The behaviour we rely on (locking, ahead-of-binary tolerance) is ours and tested in
`internal/db/db_test.go`. If we later need features such as Go-coded migrations, we revisit this.
