---
title: "0011. Identity and access: users, groups, permission targets and API keys in Postgres"
description: "ADR 0011: Stashyard keeps users, groups, permission targets, API keys and service accounts in PostgreSQL, with local, OIDC, SAML sign-in and keyless CI."
---
# 0011. Identity and access: users, groups, permission targets and API keys in Postgres

- Status: accepted
- Date: 2026-12-10
- Supersedes: [0010](0010-bootstrap-authorization.md)

## Context

Requirements §7, §7.1 and §7.2 call for local, OIDC and SAML sign-in, groups mapped from identity providers,
permission targets, self-service expiring API keys, service accounts, keyless CI and an exportable audit log. Nodes
are stateless (ADR 0004): any node must accept any session or key, and disabling a user must take effect on every
node at once.

## Decision

- **One store, `internal/iam`, in Postgres.** Users (people and group-owned service accounts), groups, permission
  targets with grants, API keys, portal sessions and CI trust rules. Secrets are random, prefixed (`sy_` for keys)
  and stored only as SHA-256 hashes; passwords use bcrypt with a lockout after repeated failures.
- **Sessions are opaque random tokens checked against Postgres on every request**, not self-contained signed
  tokens. Revocation (logout, disable, password change) is immediate on every node, with no shared signing key to
  rotate, at the cost of one indexed lookup per request.
- **The permission policy is a snapshot** of targets, grants and memberships cached on each node and invalidated
  through LISTEN/NOTIFY (topic `iam`), so permission checks do not query the database. Manage implies every action
  and every action implies read. A key's scope (repositories, read-only) intersects its owner's current
  permissions, so a key never does more than its owner and loses access when the owner does.
- **Every request is checked against the owner**: a key or session of a disabled or deleted user is rejected.
  Invalid credentials get 401 and never fall back to anonymous access.
- **Anonymous read is a per-repository flag**, off by default.
- **`internal/auth.Service` implements the existing `Authorizer` interface**, now with the artifact path so
  path-limited targets work. Handlers are unchanged apart from passing the path. The bootstrap token from ADR 0010
  stays as an optional break-glass admin credential.
- **SSO** (`internal/sso`): OIDC with PKCE and nonce (coreos/go-oidc), SAML 2.0 (crewjam/saml) with an
  assertion-replay table in Postgres so a replay is caught on any node. Login state lives in a signed, short-lived
  cookie keyed from the secrets key, so the callback can land on any node. Group claims map to Stashyard groups
  through each group's `externalNames` and are re-synced at every login.
- **Keyless CI** exchanges a CI system's OIDC token for a short-lived key (at most 12 hours) for a service account,
  when a trust rule matching the issuer, audience and claim patterns exists.
- **Config as code** (`internal/declarative`): one YAML document of groups, service accounts, repositories,
  permission targets and CI trust rules, applied idempotently at startup or with `stashyard apply`.
- **Audit log** in Postgres (`audit_log`), written for sign-ins, key and identity changes, uploads, deletes and
  configuration changes, exported as JSON, JSON Lines or CSV.

## Consequences

- Every request with credentials costs one indexed query for the session or key and its owner. Recording a key's
  use (last used, from which network) happens in the background, at most once per key per minute on each node,
  plus once per new network; use pattern changes (a new network, use after a long idle period) are audited.
- Not implemented when this record was accepted, tracked against §7: LDAP/Active Directory sign-in, the expiry
  reminder emails and portal banners, the "set me up" page, and SCIM (phase 2). A user removed in the identity
  provider kept working keys until an admin disabled them, because OIDC and SAML only tell Stashyard about users
  when they sign in.
- Update: LDAP and Active Directory sign-in with an hourly directory sync, GitHub sign-in, expiry reminders (portal
  banner, and email with `smtp`), the "set me up" page, per-group default and maximum key lifetimes, and artifact
  properties (the `annotate` action, see [artifact properties](../properties.md)) have since shipped. The
  removed-user gap is narrowed by the LDAP sync, OIDC token refresh checks (`refreshCheck`), GitHub membership
  checks (`membershipCheck`) and an inactivity limit on SSO and LDAP users' keys (see
  [configuration](../configuration.md#users-api-keys-and-permissions)). For SAML, and for OIDC and GitHub providers
  without those checks, Stashyard learns of a removal only at sign-in. SCIM is still phase 2.
- Update: SCIM 2.0 provisioning for OIDC and SAML providers has shipped ([ADR 0019](0019-scim-provisioning.md)):
  a provider that provisions through SCIM tells Stashyard about a removal as it happens.
- Follow-up: a group's `externalNames` are not bound to an identity provider, so with several providers a group
  name asserted by one provider also maps for the others. Bind mappings to a provider before supporting
  identity providers that different organizations control.
