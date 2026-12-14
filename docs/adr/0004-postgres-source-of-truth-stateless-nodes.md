---
title: "0004. PostgreSQL as the single source of truth; stateless nodes"
description: "ADR 0004: all Stashyard metadata and coordination live in PostgreSQL, so nodes are stateless, need no sticky sessions and can be killed or added at any time."
---
# 0004. PostgreSQL as the single source of truth; stateless nodes

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §1.3 and §5: 1..N identical nodes behind any load balancer, no sticky sessions, any node killable at
any time, and read-after-write across nodes as soon as an upload returns.

## Decision

- All durable state lives in PostgreSQL 16+ (metadata, users, tokens, sessions, jobs, audit, vulnerability index)
  and the object store (blob bytes). Nodes hold only caches.
- Access via `pgx`. Migrations are embedded in the binary and run under a Postgres advisory lock so concurrent
  rolling-upgrade nodes cannot race. Migrations are expand/contract: a release must run against the schema of
  the previous minor release.
- An artifact becomes visible exactly when its transaction commits.
- Node-local metadata caches are invalidated through `LISTEN/NOTIFY`. Notifications only affect freshness:
  every cache entry also has a short TTL, and a node that (re)connects its listener drops all cached metadata.
- Sessions are signed tokens checked against Postgres for revocation, so disabling a user takes effect on every
  node at once.

## Consequences

Postgres availability bounds Stashyard availability; production installs use managed or replicated Postgres, and
nodes must reconnect cleanly after failover (tested in the HA layer). There is no node-to-node protocol to build
or secure.
