---
title: "0006. Postgres job queue, advisory locks and cluster single-flight"
description: "ADR 0006: Stashyard runs background jobs, leader tasks and single-flight remote downloads on PostgreSQL queues and advisory locks, with no Redis or broker."
---
# 0006. Postgres job queue, advisory locks and cluster single-flight

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §5: background jobs runnable by any node, leader-only tasks, and remote downloads fetched once
cluster-wide even when many nodes are asked at once. We want no extra infrastructure (no Redis, no broker).

## Decision

- **Jobs:** a `jobs` table claimed with `SELECT ... FOR UPDATE SKIP LOCKED`, with a lease (`locked_until`) that the
  worker extends while running. Expired leases are re-claimed, so a killed node's jobs are retried. Jobs are
  idempotent. Uniqueness keys enforce "one cleanup run per repository at a time".
- **Leader-only tasks** (schedulers, GC, DB refresh dispatch) run on whichever node holds a session-level advisory
  lock; losing the connection releases it and another node takes over.
- **Single-flight:** an uncached remote fetch takes a transaction-scoped advisory lock keyed by a hash of
  (repository, coordinates). The holder downloads and commits; waiters, after acquiring the lock, find the
  committed artifact and stream it from storage. Within one node an in-process single-flight avoids even
  queueing on the database.

## Consequences

Advisory-lock keys are 64-bit hashes; collisions only cause extra waiting, never incorrectness. Long downloads
hold a database connection while locked, so the pool must be sized for concurrent cold fetches.
