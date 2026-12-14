---
title: "0010. Bootstrap token authorization until users and permissions exist"
description: "ADR 0010: before users and permissions existed, a bootstrap token authorized Stashyard writes and admin calls, so the core platform was secure by default."
---
# 0010. Bootstrap token authorization until users and permissions exist

- Status: superseded by [0011](0011-identity-and-access.md)
- Date: 2026-12-10

## Context

The core platform ships before users, groups, permission targets and API keys (requirements §7). It still needs to
be secure by default (§1.4): nobody may write or administer a node without authorization.

## Decision

`internal/auth` defines an `Authorizer` interface with `Authorize(request, repository, action)` and `Admin(request)`.
Every API and format handler calls it before acting. The first implementation, `auth.Bootstrap`, allows anonymous
reads and requires a single admin token (`STASHYARD_BOOTSTRAP_TOKEN`, as a bearer token or the password of HTTP
basic auth) for uploads, deletes and repository management. With no token configured, the node is read-only.

## Consequences

The authentication area replaces `Bootstrap` with a real authorizer behind the same interface, so handlers do not
change. Anonymous read will then become a per-repository setting, as §7 requires.
