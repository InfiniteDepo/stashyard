---
title: "Provision users with SCIM"
description: "Provision Stashyard users and groups from Microsoft Entra ID, Okta or another IdP with SCIM 2.0, so deactivated users lose their API keys and sessions at once."
---
# Provision users with SCIM

Identity providers such as Microsoft Entra ID and Okta can create, update, disable and delete Stashyard users and
groups as they change in the directory, through SCIM 2.0 (RFC 7643, RFC 7644). Without SCIM, Stashyard learns
that a user left only when it asks the provider (see
[Users removed at the identity provider](../configuration.md#users-removed-at-the-identity-provider)): for SAML
providers, that means a removed user's API keys keep working until the inactivity limit passes. With SCIM, the
provider tells Stashyard at once, and the user's keys and sessions stop on every node.

SCIM works alongside single sign-on, not instead of it. Each SCIM connection is bound to one configured
[OIDC or SAML provider](../configuration.md#single-sign-on): the users it creates belong to that provider, sign in
through it, and are the same accounts that the provider's sign-ins would create.

## Set it up

1. Configure the OIDC or SAML provider that users sign in with, if it is not already configured.
2. Create a SCIM token for that provider. The secret (`syscim_...`) is shown once:

    | Where | How |
    | --- | --- |
    | Portal | **SCIM** → *Create a token*, choosing the provider |
    | CLI | `stashyard admin scim create-token -provider corp -name entra-provisioning` |
    | API | `POST /api/v1/scim/tokens` with `{"provider": "corp", "name": "entra-provisioning"}` |

3. In the identity provider, set up SCIM provisioning with:
    - **Tenant URL** (Entra ID) or **SCIM connector base URL** (Okta): `<publicURL>/scim/v2`, for example
      `https://registry.example.org/scim/v2`;
    - **Secret token** (Entra ID) or **HTTP Header** authentication (Okta): the token;
    - Okta's **Unique identifier field for users**: `userName`.
4. Map the provider's user name to SCIM `userName` (the default in both Entra ID and Okta).
5. Make sure a provisioned user is recognized at sign-in (see
   [Matching SCIM users to sign-ins](#matching-scim-users-to-sign-ins)). **In Entra ID, change the `externalId`
   mapping to `objectId`**, as below: Entra ID's default sends `mailNickname`, which no sign-in carries, and an
   OIDC provider without `scimUserNameClaim` then cannot sign provisioned users in.
6. Test with one user, then assign the rest.

Only SCIM tokens are accepted at `/scim/v2`: API keys, sessions, passwords and the bootstrap token get `401`. A
SCIM token is accepted nowhere else. A token acts on its own provider's users and groups only: a token for `corp`
cannot see, change or join groups with the users of another provider. If a token cannot be checked because the
database is unreachable, the request gets `503` with `Retry-After`, which identity providers retry, rather than
`401`, which they report as a broken connection; the cause is in the server log.

### Manage tokens

Tokens are listed with their hint and when they were last used, never their secret
(`stashyard admin scim tokens`, `GET /api/v1/scim/tokens`, or the portal's **SCIM** page). To rotate one without a
gap, create a new token for the same provider (`stashyard admin scim rotate-token <id>`), update the identity
provider, then delete the old one (`stashyard admin scim delete-token <id>`): the old token works until it is
deleted. Each change is audited (`scim.token.create`, `scim.token.rotate`, `scim.token.delete`).

A token can also come from the node configuration, for deployments that keep every secret outside the database.
Such a token is never written to the database and cannot be listed or deleted through the API:

```yaml
auth:
  scim:
    revokeDisabledAfter: 30d            # see "Deactivation" below
    tokens:
      - provider: corp
        tokenFile: /run/secrets/scim-token   # or token: (at least 32 characters; may be a keyvault: reference)
```

## What SCIM changes

| SCIM | Stashyard |
| --- | --- |
| `userName` | the username of a user SCIM creates, lowercased; matched case-insensitively (see below). A later change of `userName` is matched from then on, but does not rename the user |
| `displayName`, or `name.formatted`, or `name.givenName` + `name.familyName` | display name |
| the primary email (else the `work` one, else the first) | email |
| `active` | disabled, with the user's API keys (see below) |
| `externalId` | kept and returned; matched with an existing user's external id and a sign-in's immutable ids (see below) |
| group `displayName` | the group's SCIM name; the group name of a group SCIM creates |
| group `members` | the group's SCIM members |

Other attributes (titles, addresses, phone numbers, the enterprise extension, passwords) are accepted and ignored.

A username never changes once the user exists: it names the user in the audit log, in what they uploaded and in
permission grants, and other servers restored from configuration as code know them by it. When the provider changes
a user's `userName` (a name change, say), Stashyard matches the user by the new `userName` and updates their
display name and email, and the username stays. An admin who wants the new name can create a new account.
Usernames are 1-256 characters of `a-z`, `0-9`, `.`, `_`, `@`, `+` and `-`, starting with a letter or digit, so
email-style user names such as `ada.lovelace+ops@example.com` work as they are.

The service provider configuration (`/scim/v2/ServiceProviderConfig`) advertises what is supported: `PATCH`,
filters of the form `attribute eq "value"` joined with `and` (on `userName`, `externalId` and `id` for users;
`displayName`, `externalId` and `id` for groups; at most 10 comparisons and 1 KiB, else `400 invalidFilter`), and
pagination with `startIndex` and `count` (at most 1000 per
page). Bulk requests, sorting, ETags and password changes are not. Stashyard accepts the forms Entra ID and Okta
send besides the RFC's: operation names in any case, booleans as the strings `"True"` and `"False"`, operations
without a path whose value is an object, `members[value eq "<id>"]` paths, `emails[type eq "work"].value`, and
`excludedAttributes=members`.

### Existing users

When the provider creates a user that already exists under its provider (someone who signed in before SCIM was set
up), Stashyard adopts that account rather than creating another: their keys, permissions and history stay. The
match is case-insensitive, on the user's name at their last sign-in (see below), their external id or their
username; an `externalId` equal to their external id (their OIDC `sub` or SAML NameID) matches them too. A
`userName` that matches two accounts, such as two accounts whose ids differ only by case, is refused with `409` and
a message naming them; an admin must merge or delete the extra account first. A `userName` whose
lowercase form is the username of a local user or of another provider's user is refused with `409` too: SCIM never
takes over an account of another source.

### Matching SCIM users to sign-ins

A user SCIM creates has no external id until their first sign-in. At that sign-in, Stashyard finds the account and
binds the sign-in's subject to it; from then on the subject identifies the user, as for any SSO user. The account is
found, in this order:

1. by SCIM's **`externalId`**, compared exactly (case-sensitively) with the sign-in's immutable ids: for **OIDC**,
   the `sub` claim and the `oid` claim (Entra ID's object id); for **SAML**, the NameID.
2. by SCIM's **`userName`**, compared case-insensitively with:
   - for **SAML** providers, the NameID, or the attribute named by `scimUserNameAttribute`;
   - for **OIDC** providers, the claim named by `scimUserNameClaim`, **only if it is set**. Names such as
     `preferred_username` or `email` can change and be given to someone else later, so an OIDC provider without
     `scimUserNameClaim` binds by `externalId` alone.

```yaml
auth:
  oidc:
    - name: corp
      # ...
      scimUserNameClaim: upn            # unset by default: bind by externalId only
  saml:
    - name: okta
      # ...
      scimUserNameAttribute: login      # default: the NameID
```

For matching by `externalId`, the provider must send an id that its sign-ins carry:

- **Entra ID** sends `mailNickname` as `externalId` in its default user mapping, which matches no sign-in. Map
  the user's object id instead, which OIDC sign-ins carry as the `oid` claim:
    1. In the Microsoft Entra admin center, go to **Entra ID** → **Enterprise apps** and open the application.
    2. Select **Provisioning**, then under **Manage**, **Attribute Mapping**, and the **Users** mapping
       (*Provision Microsoft Entra ID Users*).
    3. Select the pencil icon on the `externalId` row, set **Source attribute** to `objectId`, select **OK**, then
       **Save**.

    For SAML sign-ins, the object id matches only if the application sends it as the NameID (by default it sends
    the user principal name, which then matches SCIM's `userName`). Users provisioned before the change get the
    new `externalId` at the provider's next update of them.
- **Okta** sends the Okta user id (`00u…`) as `externalId`, which is the `sub` of Okta's OIDC tokens: no change is
  needed for OIDC. For SAML, the NameID is usually the Okta username, which matches SCIM's `userName`.
- If the provider cannot send such an id, set `scimUserNameClaim` (OIDC) to a claim that holds SCIM's `userName`
  (in Entra ID, `preferred_username` holds the user principal name in v2.0 tokens).

Choose a claim or attribute that holds the same value as SCIM's `userName` and that users cannot change themselves.
Some SAML identity providers send a persistent, opaque NameID (Keycloak, for example): set
`scimUserNameAttribute` to the attribute holding the user name, or have the provider send it as the NameID.
If no account matches, the sign-in creates a new user as usual. If its username is taken by a provisioned user
who has not signed in yet, the sign-in is refused: the user sees a generic error, and the server log and the
audit log (`login`, failed) say that the provisioned user was not matched and point to the `externalId` mapping
and `scimUserNameClaim`.

If SCIM created a user for someone who already had an account that its matching did not find (they signed in
before Stashyard knew their name at the provider, and SCIM's `userName` differs from their username), their next
sign-in merges the SCIM user into their account, if the SCIM user's `externalId` (or `userName`, as above) matches
that sign-in: the SCIM user's group memberships, permissions and API keys move to the account, which SCIM manages
from then on, and the SCIM user is removed. The identity provider can keep using the SCIM id it was given; the
resource it returns has the account's id. If the SCIM user was disabled, the account is disabled too. A SCIM user
is never merged into an admin account: that is audited as `scim.user.merge-refused` and left to an admin. A
provider never has two live SCIM users with the same `userName`.

Each sign-in also records its immutable ids, so SCIM finds a person who has signed in once (with this version)
by `externalId` without waiting for another sign-in, which someone who works only with API keys may never do: a
`POST` with that `externalId` adopts their account, and a `PATCH` that gives a provisioned user that
`externalId` merges it into their account at once. `active=false` and `DELETE` then reach the account and its keys.

Users whose last sign-in predates the upgrade to this version, or happened on a node still running the previous
release, have no recorded ids yet. Until they sign in again, SCIM can find them only by `userName` (and the
`externalId` if it equals their sign-in's subject), so a provider that sends another `userName` creates a second,
provisioned user for them, whose `active=false` and `DELETE` do not reach their account or its API keys. To close
that gap:

- ask those users to sign in once after the upgrade has finished (`lastLoginAt` in the users API shows who has
  not): the sign-in records their ids, and merges a second user SCIM created meanwhile into their account;
- set `scimUserNameClaim` (OIDC) or `scimUserNameAttribute` (SAML) to a claim holding SCIM's `userName`: a
  sign-in then also matches by name, so it merges that second user even when the provider's `externalId` is no
  id its sign-ins carry.

A user whose username here is SCIM's `userName` needs neither: SCIM finds them by it. Until the others have signed
in, check the users the provider provisions for duplicates of existing accounts.

## Deactivation and deletion

**`active=false`** (Entra ID: the user is unassigned, blocked or soft-deleted; Okta: the user is deactivated or
unassigned) disables the user at once, on every node:

- their sessions end, their stored OIDC refresh token is dropped and the `user.disabled` webhook event is sent;
- their API keys are **disabled, not revoked**: they get `401` from the next request on.

Providers send `active=false` for reversible cases too, so `active=true` enables the user and their keys again.
Keys that stay disabled for `auth.scim.revokeDisabledAfter` (**30 days** by default), while their owner is still
disabled by SCIM, are revoked for good by an hourly job, run by one node of the cluster at a time; each revocation
is audited as `token.revoke` by `system`, in the transaction that revokes it.

**`DELETE`** soft-deletes the user: they are disabled, their API keys and sessions are revoked, and they leave
every group SCIM manages. The account stays for the audit log and the names of what they uploaded, and SCIM no
longer sees it (`404`). If the provider creates the same `userName` again, the account comes back, enabled, without
the revoked keys.

Who decides wins in this order:

- **The last enabled admin** cannot be disabled or deleted through SCIM, as only the bootstrap token could repair
  that: `active=false` and `DELETE` are refused with `400` (`invalidValue`), which the provider reports, and audited
  as `scim.user.refused`. Make another user an admin first.
- **An admin** can disable a user, and SCIM's `active=true` does not enable them again. An admin who enables a user
  SCIM disabled enables their disabled keys too. If SCIM sent `active=false` (or `DELETE`) while an admin had the
  user disabled, an admin who enables them later gets SCIM's disable instead: the user stays disabled, now by
  SCIM, with their keys, until SCIM sends `active=true` or an admin enables them a second time. The response of
  that enable says so in `warnings`, the portal shows it, and it is audited as `scim.user.inactive-applied`. The
  user's `scim.inactiveRequestedAt` shows the pending request in the API, and the portal's user page explains it.
  The only enabled admin's enable always stands (the bootstrap token's, in a recovery, say), with a warning,
  audited as `scim.user.inactive-overridden`.
- Disabling, demoting or deleting an admin through the users API or configuration as code takes the same lock as
  SCIM's `active=false` and `DELETE`, so one of each at once cannot leave no enabled admin.
- **Configuration as code** never enables a user SCIM disabled: it keeps them disabled, returns a warning in the
  apply result and audits `user.enable-refused`. Otherwise every `apply.file` at startup would undo the provider's
  decision.

SCIM users stay subject to `auth.tokens.ssoInactivityLimit`: a SCIM update is not a sign-in, so it does not count
as the provider vouching for the user. A provisioned user who never signs in, or a SCIM connection that stops,
still has their keys stop when the limit passes.

**Service accounts** belong to groups, not to people, so their keys keep working when a member is deprovisioned.
When the last enabled member of a group that owns service accounts is disabled or deleted through SCIM, Stashyard
logs it and audits `group.orphaned-service-accounts`, so an admin can give the accounts a new owner.

## Groups

A group the provider pushes is created as a new Stashyard group, named after its `displayName` (lowercased, with
other characters than `a-z`, `0-9`, `.`, `_` and `-` turned into `-`): `Data Platform` becomes `data-platform`.
A `displayName` with none of those characters becomes `scim-group`. SCIM owns that group's name and description,
and the provider deleting it deletes it, with its grants.

SCIM never takes over an existing group by its name, because the name of a group in one provider says nothing
about a group of the same name made by an admin or another provider. If the name is taken (by such a group, or
because two `displayName`s such as `Dev Ops` and `Dev-Ops` make the same name), the new group's name gets a short
suffix that depends only on the provider and the `displayName`, such as `dev-ops-3fa94c1e`, so it is the same on
every server. Only a `displayName` the provider already has (compared case-insensitively) is refused with `409`.
To have the provider manage an existing group's members instead, map it before the provider pushes the group:

| Where | How |
| --- | --- |
| CLI | `stashyard admin scim link-group developers -provider corp -display-name "Developers"` |
| API | `PUT /api/v1/groups/developers/scim` with `{"provider": "corp", "displayName": "Developers"}` |
| Config as code | `scim: {provider: corp, displayName: Developers}` on the group in a [configuration document](../config-as-code.md); leaving `scim` out keeps the mapping |

The provider then finds the group by its `displayName` (case-insensitively) and manages its SCIM members. Remove
the mapping with `stashyard admin scim unlink-group developers` or `DELETE /api/v1/groups/developers/scim`, which
removes the SCIM members. A mapped group keeps its name, description and settings, and the provider deleting it
only unmaps it; so does deleting a group that owns service accounts.

A group's members come from three places, each managing only its own: members an admin or configuration as code
lists (`members`), members a sign-in maps through `externalNames` (`ssoMembers`), and members SCIM manages
(`scimMembers`). A user listed by more than one stays a member until each of them has removed them. SCIM may add
only users its own provider provisioned.

## Upgrading a running cluster

The migration adds columns and widens checks without locking tables for long, so nodes of the previous release keep
running while it is applied. Until every node runs this release:

- older nodes refuse usernames with `+`, or longer than 128 characters, in their own API requests and
  sign-ins;
- removing a group member on an older node removes a membership that only SCIM gave; the provider adds it back
  when it next sends the group. This fails closed: no one gains access. A membership with other sources too keeps
  them;
- a sign-in on an older node does not record the ids SCIM finds key-only users by (see
  [Matching SCIM users to sign-ins](#matching-scim-users-to-sign-ins)): ask users to sign in once more after the upgrade has finished;
- a sign-in on an older node does not record its group claims on a membership SCIM already gave (the row exists,
  and the older node's insert does nothing): the member stays, through SCIM, and the next sign-in on an upgraded
  node records the claims.

Set up SCIM after the upgrade has finished.

## Monitor it

`stashyard_scim_requests_total{provider, resource, method, code}` counts SCIM requests
([Observability](../observability.md)). The audit log records every change a SCIM client makes, with the actor
`scim:<provider>` and the token used: `user.create`, `scim.user.adopt`, `scim.user.restore`, `scim.user.update`,
`user.disable`, `user.enable`, `scim.user.delete`, `group.create`, `group.update`, `group.delete` and
`scim.group.unlink`; a refused change is audited as `scim.user.refused`. A merge of a user SCIM created into an existing account at sign-in is audited as
`scim.user.merge` by `system`.
