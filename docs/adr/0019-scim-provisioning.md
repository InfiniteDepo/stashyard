---
title: "0019. SCIM provisioning bound to a sign-in provider"
description: "ADR 0019: Stashyard provisions users and groups with SCIM 2.0, each SCIM connection bound to one OIDC or SAML provider, so leavers lose access at once."
---
# 0019. SCIM provisioning bound to a sign-in provider

- Status: accepted
- Date: 2026-12-13

## Context

Requirements §7 asks for SCIM 2.0 user and group provisioning (issue #44). OIDC and SAML tell Stashyard about a
user only when they sign in, so a user removed at a SAML provider kept working API keys until the inactivity limit
passed (ADR 0011, docs/configuration.md "Users removed at the identity provider"). Entra ID and Okta push changes
through SCIM instead, as they happen.

SCIM brings forces of its own. Its `userName` is compared case-insensitively, and directories use email-style names
with `+`, longer than the 128 characters Stashyard allowed. Providers send `active=false` for reversible cases (a
blocked sign-in, Entra ID's 30-day soft delete, leave) as well as for departures. Group memberships now have three
writers (admins and configuration as code, sign-in group claims, SCIM) that must not undo each other, on a cluster
where nodes of the previous release may still be running during an upgrade. And a SCIM group named like an existing
group says nothing about whether it is that group.

## Decision

- **SCIM 2.0 at `/scim/v2`** (package `internal/scim`): Users, Groups, ServiceProviderConfig, ResourceTypes and
  Schemas, in `application/scim+json` with RFC 7644 errors. Filters are `attribute eq "value"` joined with `and`;
  PATCH accepts the forms Entra ID and Okta send. Bulk, sorting and ETags are not offered.
- **Its own credential.** SCIM tokens (`syscim_...`) are stored hashed in `scim_tokens`, or come from the node
  configuration (never stored). They are accepted only at `/scim/v2`, and nothing else is accepted there. Admins
  manage them through the API, CLI and portal; rotation creates a second token and keeps the first until it is
  deleted.
- **A token is bound to one OIDC or SAML provider.** Its users get that provider's source (`oidc:<name>` or
  `saml:<name>`), so a SCIM user and the same person's sign-in are one account. A token sees and changes only its
  provider's users and groups.
- **Matching.** `userName` is lowercased into the username of a user SCIM creates (a later change of `userName`
  changes what the user is matched by, never the username) and matched case-insensitively against the provider's
  existing users: their name at the last sign-in, external id or username. One match is adopted; two (accounts
  that differ only by case) are a `409` naming them; an account of another source is never taken over. At first
  sign-in, a user SCIM created is found by an `externalId` equal to an immutable id of the sign-in (OIDC `sub` or
  `oid`, SAML NameID), else by the SAML NameID (or `scimUserNameAttribute`) or, only if configured, the OIDC
  `scimUserNameClaim`, and bound to the sign-in's subject. OIDC name claims can be changed and reused, so they are
  never matched by default. Usernames widen to 1-256
  characters including `+`, for every origin.
- **Deactivation is reversible; deletion is not.** `active=false` disables the user, ends their sessions and
  disables their API keys (`tokens.disabled_at`), which stop at once on every node. `active=true` enables them
  again. Keys disabled longer than `auth.scim.revokeDisabledAfter` (30 days) are revoked by an hourly queued job
  that one node runs at a time. `DELETE` soft-deletes: keys and sessions are revoked, SCIM memberships dropped, and
  the row kept; the same `userName` created again restores the account without its keys. An admin's disable wins
  over SCIM's `active=true`; configuration as code never enables a user SCIM disabled. SCIM updates do not count
  as the provider vouching for a user, so `ssoInactivityLimit` still applies.
- **Membership sources, not a new primary key.** `group_members` keeps its `(group_id, user_id)` key and gains
  `sources text[]` (`local`, `sso`, `scim:<provider>`). Each writer adds or removes only its own source; the row
  goes when no source is left. A trigger derives the old `origin` column from the sources and gives rows written by
  nodes of the previous release their source, so those nodes keep working during a rolling upgrade.
- **Groups link only by an admin's mapping.** A SCIM group creates a new group, which SCIM then owns. It links to an
  existing group only when an admin maps that group to the provider and SCIM `displayName`
  (`PUT /api/v1/groups/{name}/scim`); a taken name gives the new group a stable suffix (a hash of the provider and
  `displayName`), and only a `displayName` the provider already has is a `409`. Deleting a mapped group,
  or one that owns service accounts, through SCIM unmaps it instead.

## Consequences

- SAML users can be deprovisioned at once, closing the gap ADR 0011 left open, for providers that support SCIM.
- Usernames with `+` or over 128 characters exist only after every node runs this release; older nodes refuse them
  in their own requests until upgraded, and a membership removal on an older node removes SCIM rows too (fail
  closed: no one gains access; the provider restores them when it next sends the group).
- Every place that writes `group_members` must go through the source helpers; the tests for membership sources
  and for older nodes' writes guard that.
- The authorization matrix has a `scim` class: every `/scim/v2` route refuses every other credential, and the SCIM
  token is refused everywhere else. Synthetic Entra ID and Okta conversations, a two-node deprovisioning test and a
  mutation check of the deprovisioning path guard the behaviour.
- Requirements that need a real directory (the exact payloads of each provider version) are covered by synthetic
  fixtures only; differences found in the field are fixed by extending the PATCH normalisation, with a fixture.
