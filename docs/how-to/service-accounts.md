---
title: "Service accounts and their keys"
description: "Stashyard service accounts for CI pipelines and servers: no password, API keys only, owned by a group that manages their keys, with permissions like any user."
---
# Service accounts

A service account is an account for CI pipelines, servers and other software rather than a person. It has no
password and cannot sign in to the portal: it works only through API keys. It gets permissions the way a user
does, from grants in [permission targets](../configuration.md#users-api-keys-and-permissions), and each of its keys
can be narrowed further to some repositories or to read-only.

Every service account is owned by a group. Members of the owner group manage the account's API keys themselves,
without an admin: they create, list, rotate and revoke them. Admins can manage the keys of every service account.
Everything below can be done in four equivalent places, the portal, the CLI, the REST API and configuration as
code, all with the same permission checks.

## Create a service account and its owner group

Only admins create service accounts. The owner group must exist first, and cannot change once the account is
created; a group that owns a service account cannot be deleted while it does.

| Where | How |
| --- | --- |
| Portal | **Users** → *Add a user*, account type *Service account*, and the owner group |
| CLI | `stashyard admin groups put release-bots -members alice,bob`, then `stashyard admin users create -service -owner-group release-bots -email owner@example.com ci-publisher` |
| API | `POST /api/v1/users` with `{"username": "ci-publisher", "kind": "service", "ownerGroup": "release-bots", "email": "owner@example.com"}` |
| Config as code | `groups:` and `serviceAccounts:` in a [configuration document](../config-as-code.md) |

```yaml
groups:
  - name: release-bots
    members: [alice, bob]                # who manages the account's keys
    tokenMaxLifetime: 90d                # optional: the account's keys follow its owner group's lifetimes
serviceAccounts:
  - name: ci-publisher
    displayName: CI publisher
    ownerGroup: release-bots
permissions:
  - name: libs-publish
    repositories: [libs-release]
    grants:
      - {user: ci-publisher, actions: [read, deploy]}
```

Grant the account what it needs with a permission target (`user: ci-publisher`), or by making it a member of a
group that has the grants.

## Create keys

A member of the owner group (or an admin) creates the account's keys. The secret is shown once, when the key is
created, and only its hash is stored: copy it into the CI system's secret store right away.

| Where | How |
| --- | --- |
| Portal | **API keys** → *Service accounts* lists the accounts you manage → *API keys of ci-publisher* (`/ui/tokens?serviceAccount=ci-publisher`; admins also find the link on the account's Users page) → *Create a key* |
| CLI | `stashyard admin tokens create -service-account ci-publisher -name pipeline -repositories libs-release -expires-in 90d` |
| API | `POST /api/v1/tokens` with `{"name": "pipeline", "serviceAccount": "ci-publisher", "repositories": ["libs-release"], "expiresIn": "90d"}` |
| Config as code | Not possible: a configuration document never holds secrets. Declare the account and its owner group there, and create keys in one of the other places, or use [keyless CI](#keyless-ci-instead-of-stored-keys) |

Clients use a key as the password with the account's name as the username (for example in `docker login
registry.example.org -u ci-publisher`), or as a bearer token. `GET /api/v1/auth/me` with the key shows whose key it
is. Listing the account's keys (`stashyard admin tokens list -service-account ci-publisher`, `GET
/api/v1/tokens?serviceAccount=ci-publisher`) shows each key's name, scope, expiry and last use, never a secret.

`GET /api/v1/auth/me` lists the service accounts you manage in `serviceAccounts`; it is what the portal's API keys
page shows. Someone outside the owner group gets `403` when they try to list or create the account's keys, and
`404` for any of its keys by id.

## Rotate and revoke keys

Rotating replaces a key's secret with a new one, keeping its name and scope and renewing its expiry: the old
secret stops working at once on every node. A key that rotates itself (the request is authenticated with the key
being rotated) keeps its current expiry instead, and a key that rotates another key gives it no later expiry than its
own: signing in renews a key in full. Revoking deletes the
key.

| Where | Rotate | Revoke |
| --- | --- | --- |
| Portal | *Rotate* on the key's row; the new secret is shown once | *Revoke* on the key's row |
| CLI | `stashyard admin tokens rotate <id>` (the id is in `tokens list -service-account ci-publisher`) | `stashyard admin tokens revoke <id>` |
| API | `POST /api/v1/tokens/{id}/rotate` | `DELETE /api/v1/tokens/{id}` |

Only a session or an unrestricted API key can rotate or revoke other keys: a key limited to repositories or issued
to a CI job can rotate or revoke only itself, and a read-only key cannot rotate keys at all. Likewise, a key limited
to repositories or read-only cannot create a service account's keys. Every creation, rotation and revocation is recorded in
the audit log (`token.create`, `token.rotate`, `token.revoke`) with the person who did it as the actor and the
service account as the target.

## Expiry and reminders

A service account's keys follow the same [lifetime rules](../configuration.md#api-key-lifetimes) as anyone's: the
global policy, or the owner group's `tokenMaxLifetime` and `tokenDefaultLifetime` if it sets them. Expired keys stop
working on their own.

Expiry reminders go to the key's owner, which for these keys is the service account:

- **Email** (with [`smtp`](../configuration.md#users-api-keys-and-permissions) configured) is sent 30 and 7 days
  before a key expires to the service account's email address. Give the account an address the owner group reads,
  such as a team list: when creating it (`-email`, `"email"`), on its page under **Users**, or with
  `PATCH /api/v1/users/ci-publisher` and `{"email": "owner@example.com"}`. Configuration as code leaves a service
  account's email address as it is. An account without an address gets no email.
- **The portal's banner** shows only your own keys, not those of the service accounts you manage. Check the
  account's API keys page, or, as an admin, list what expires soon:
  `stashyard admin tokens list -owner ci-publisher -expiring-within 30d`.

Rotate a key before it expires to renew it, signed in (with a key, the expiry is kept or capped as above):
rotating also renews its reminders.

## Disable a service account

Disabling the account (portal Users page, `stashyard admin users disable ci-publisher`, `PATCH
/api/v1/users/ci-publisher` with `{"disabled": true}`, or `disabled: true` in configuration as code) stops all its
keys and its keyless CI trust rules at once, on every node. Enabling it again brings its keys back.

## Keyless CI instead of stored keys

CI systems that issue OIDC tokens (GitHub Actions, Azure DevOps and others) need no stored key at all: a
trust rule lets a job exchange its OIDC token for a short-lived key of a service account. Admins manage trust rules
in the portal (**Administration** → **CI trust**), with `stashyard admin ci-trust` (`list`, `get`, `create`,
`update`, `delete`), with `/api/v1/ci-trust`, or as `ciTrust` in configuration as code:

```sh
stashyard admin ci-trust create example-repo-main -issuer https://token.actions.githubusercontent.com \
  -audience https://registry.example.org -claim repository=example-org/example-repo -claim ref=refs/heads/main \
  -service-account ci-publisher -repositories libs-release -token-lifetime 1h
stashyard admin ci-trust update example-repo-main -token-lifetime 30m   # change only what is given
```

See [Keyless CI](../configuration.md#keyless-ci) for the rule's fields and examples for GitHub Actions and Azure
DevOps.
