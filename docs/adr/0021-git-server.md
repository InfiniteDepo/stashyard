---
title: "0021. Git on gitdepo, with Stashyard integration and MCP for packages and images"
description: "ADR 0021: gitdepo is the Git server, not Stashyard, which integrates through SSO, CI token exchange and build links and serves MCP for packages and images."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# 0021. Git on gitdepo, with Stashyard integration and MCP for packages and images

- Status: accepted
- Date: 2026-12-16, updated 2026-12-18 (Git moved to gitdepo), accepted 2026-12-25

## Summary

[Issue #118](https://github.com/InfiniteDepo/stashyard/issues/118) asked for a Git server with pull requests and a Bitbucket Data Center compatible API, to replace Bitbucket
DC, and for an MCP server for every repository type. The first versions of this record designed that Git server
inside Stashyard. On 2026-12-18 the owner chose instead to use **[gitdepo](https://github.com/InfiniteDepo/gitdepo)**,
the project's Forgejo-based Git server, which already has most of it, and to **move every Git feature of the earlier
design to gitdepo** so none is lost. The full earlier design stays readable at
[the last version before the move](https://github.com/InfiniteDepo/stashyard/blob/659bdb158179e9f08d770e345fcaefbab0211cb4/docs/adr/0021-git-server.md).

**Decisions.**

- **Stashyard does not host Git.** No Git repositories, pull requests, SSH listener, code search or Bitbucket REST API
  in Stashyard. `git.enabled` is not added.
- **gitdepo is the Git server.** Features of the earlier design that gitdepo lacks are tracked in gitdepo's issues
  ([Where each Git feature went](#where-each-git-feature-went)).
- **Stashyard integrates with gitdepo** in four places, all optional and all off until configured:
  1. **one sign-in:** both use the same SSO provider and the same directory groups;
  2. **keyless CI:** gitdepo Actions becomes one more issuer for Stashyard's existing exchange of a CI job's OIDC
     token for a short-lived service-account key (ADR 0011), with hardening of that exchange;
  3. **build links:** artifacts, images and builds carry the commit they were built from, and the portal links to it
     in gitdepo;
  4. **MCP side by side:** Stashyard's MCP server serves packages, images, vulnerabilities and builds; gitdepo's
     serves Git and pull requests. AI clients configure both.
- **MCP for packages and images** stays in this record as designed: streamable HTTP, stateless, OAuth for interactive
  apps with no Dynamic Client Registration, and API keys for bots ([MCP for packages and images](#mcp-for-packages-and-images)).
- **No code is shared.** gitdepo is GPL-3.0 and Stashyard Apache-2.0 (ADR 0002); the two talk only over HTTP.

## Context

Issue #118 sets sixteen owner decisions for a Git server, and the owner's answers of 2026-12-16 and 2026-12-17 added
sixteen more (Kubernetes only, one volume per project, project Git pods, scale to zero, code search in version 1, and
others). The design that followed is about 2,700 lines and would be the largest component in Stashyard.

gitdepo is a fork of Forgejo maintained by the same owner. It already has, among others:

- organizations with projects, teams and user groups synced from LDAP, OIDC and SAML;
- protected branches with approval rules, code owners, organization-wide rules, push rules and a merge queue;
- pull requests with reviews, stacked pull requests and scheduled auto-merge;
- organization, project and repository access tokens with expiry, and a token scope policy;
- an audit log, rate limits, maintenance mode and trash;
- Actions, with OIDC ID tokens for jobs;
- Zoekt code search;
- a Bitbucket Data Center importer (`admin bitbucket-import`).

What gitdepo lacks from the earlier design is listed below and now tracked there. Building a second Git server in
Stashyard would duplicate gitdepo's work and split its users. The licences also rule out moving code either way:
GPL-3.0 code can't be included in an Apache-2.0 project, so the projects integrate over their APIs only.

## Decision

### Where each Git feature went

Every Git feature of the earlier design is in gitdepo already or tracked in a gitdepo issue.

| Feature of the earlier design | In gitdepo |
| --- | --- |
| Projects, repositories, permissions, HTTPS and SSH, users, groups, SSO, audit, push and pull-request webhooks | Already there (organizations, projects, teams, groups, audit log, webhooks) |
| Branch protection, approval rules, code owners, required builds | Already there |
| Pull requests with reviews, comments, merge strategies and auto-merge | Already there |
| Tasks and the "all tasks resolved" merge check | Already there ([gitdepo#30](https://github.com/InfiniteDepo/gitdepo/issues/30)); default tasks, checklist tasks, task webhooks and the rest in [gitdepo#234](https://github.com/InfiniteDepo/gitdepo/issues/234) |
| The default branch protected by default (decision 11 of #118) | [gitdepo#660](https://github.com/InfiniteDepo/gitdepo/issues/660); until then, organization-wide branch protection set as the operator guide describes |
| Needs-work, merge vetoes, `refs/pull-requests/<n>/from`, rescoping, outdated comments, optimistic version, bot badge, Bitbucket merge-strategy ids | [gitdepo#654](https://github.com/InfiniteDepo/gitdepo/issues/654) |
| Kubernetes HA, one volume per project, project Git pods, controller with a namespaced Role, scale to zero, NFSv4.1 hardening, repository lock lease, PgBouncer, sizing for 200 projects and 60,000 repositories | [gitdepo#651](https://github.com/InfiniteDepo/gitdepo/issues/651), with [#23](https://github.com/InfiniteDepo/gitdepo/issues/23) and [#41](https://github.com/InfiniteDepo/gitdepo/issues/41) |
| Per-project snapshots, incremental bundles, pull request exports, secret removal, and the open off-cluster recovery copy question | [gitdepo#652](https://github.com/InfiniteDepo/gitdepo/issues/652), with [#26](https://github.com/InfiniteDepo/gitdepo/issues/26) |
| Bitbucket clone URLs (`/scm/<KEY>/<slug>.git`, SSH on port 7999), imported Bitbucket SSH host keys, one host key set across pods, PROXY protocol | [gitdepo#659](https://github.com/InfiniteDepo/gitdepo/issues/659) |
| Bitbucket DC REST API 1.0 subset shaped as 10.2, and Bitbucket-style webhooks | [gitdepo#653](https://github.com/InfiniteDepo/gitdepo/issues/653) |
| `rules.yaml` read from the target branch, and the `devsensei.yaml` converter | [gitdepo#655](https://github.com/InfiniteDepo/gitdepo/issues/655) |
| MCP for Git and pull requests, with OAuth and access tokens | [gitdepo#656](https://github.com/InfiniteDepo/gitdepo/issues/656) |
| Code search: permission filtering in the engine, RE2 guards, search pods, reindex and purge, API and MCP | [gitdepo#657](https://github.com/InfiniteDepo/gitdepo/issues/657), with [#559](https://github.com/InfiniteDepo/gitdepo/issues/559), [#560](https://github.com/InfiniteDepo/gitdepo/issues/560) and [#268](https://github.com/InfiniteDepo/gitdepo/issues/268) |
| The full Bitbucket DC importer | [gitdepo#658](https://github.com/InfiniteDepo/gitdepo/issues/658), with [#543](https://github.com/InfiniteDepo/gitdepo/issues/543) |
| Git backup exports into a Stashyard `generic` repository (decision 4 of #118) | Optional target for the bundles of [gitdepo#652](https://github.com/InfiniteDepo/gitdepo/issues/652) |
| Future work of the earlier design: remote and virtual Git repositories, mirroring, search extras | Mirroring is in Forgejo; the rest is not tracked yet |

Each gitdepo issue links the section of the earlier design it carries, so the research behind it (Azure Files and
EFS parameters, Bitbucket's API shapes, the MCP authorization rules) is kept.

### One sign-in

- Stashyard (ADR 0011) and gitdepo sign people in through the **same OIDC or SAML provider**, and both take group
  membership from the same directory. Stashyard does not sync users or groups to gitdepo, nor the reverse.
- Usernames match when both use the same claim (`preferred_username`, or the directory account name); the operator
  guide says which claim to set on each side.
- **Leavers.** Disabling a person in the directory reaches Stashyard through SCIM (ADR 0019), the LDAP sync or the
  OIDC refresh checks, and reaches gitdepo at its LDAP or directory sync. Until then their existing keys and tokens
  keep working, so the operator guide sets up SCIM or LDAP sync on both.

### gitdepo Actions and keyless CI

Stashyard already exchanges a CI job's OIDC token for a short-lived service-account key (ADR 0011,
[Keyless CI](../configuration.md#keyless-ci)): `POST /api/v1/auth/ci/token`, trust rules at `/api/v1/ci-trust`,
`stashyard admin ci-trust`, `ciTrust` in config as code, and **Administration** → **CI trust** in the portal. gitdepo
Actions is one more issuer for it. This record adds what gitdepo needs and hardens the exchange for every issuer.

- **gitdepo's token.** gitdepo issues ID tokens to jobs that ask for them (never to runs from forks).
  - Issuer `https://<gitdepo>/api/actions`, discovery at `/api/actions/.well-known/openid-configuration`, keys at
    `/api/actions/.well-known/keys`, RS256 by default.
  - It lives `[actions] ID_TOKEN_EXPIRATION_TIME`, 1 hour by default; the operator guide recommends 10 minutes.
  - Claims like GitHub's: `sub`, `repository`, `repository_id`, `repository_owner`, `repository_owner_id`, `ref`,
    `ref_type`, `sha`, `workflow`, `workflow_ref`, `environment`, `event_name`, `head_ref`, `base_ref`, `actor`,
    `actor_id`, `run_id`, `run_number`, `run_attempt`, `namespace_path`. The default `sub` is
    `repo:<owner>-<owner id>/<repository>-<repository id>:ref:<ref>` (or `:environment:<name>`, or `:pull_request`).
  - The job asks for an audience; the trust rule's `audience` is set to Stashyard's public URL.
  - Tokens carry no `jti`, the key set holds one key, and `ref_protected` is always `false`;
    [gitdepo#661](https://github.com/InfiniteDepo/gitdepo/issues/661) tracks all three. **Rules must not use
    `ref_protected`**; protect publishing with `ref`, or with a gitdepo environment that needs reviewers.
- **Rules match immutable ids.** gitdepo's `repository` is the full path (`org/project/repo`) and changes when a
  repository moves; a deleted name can be re-created by someone else. Rules for gitdepo match `repository_id` and
  `repository_owner_id`, plus `ref`, `environment` or `workflow_ref`:

  ```yaml
  ciTrust:
    - name: gitdepo-api-main
      issuer: https://git.example.org/api/actions
      audience: https://registry.example.org
      claims: {repository_id: "4711", repository_owner_id: "12", ref: refs/heads/main}
      serviceAccount: ci-publisher
      repositories: [libs-release]
      tokenLifetime: 1h
  ```

  In claim patterns `*` stops at `/` and `**` does not, which matters for three-part project paths.
- **Hardening of the exchange, for every issuer:**
  - **Single use.** The SHA-256 of each accepted token is kept until its `exp`, like SAML assertions (ADR 0011), and
    a second exchange of the same token is refused. A token whose `iat` is more than 10 minutes old is refused
    whatever its `exp`.
  - **Algorithms.** Only RS256, RS384, RS512, ES256, ES384 and EdDSA that the issuer's discovery document also lists;
    `none` and HMAC algorithms are refused. The key is chosen by `kid`, and its type must fit the algorithm.
  - **Fetching.** The issuer comes from an admin's trust rule and is trusted as configuration, so an in-cluster
    gitdepo works. The discovery document's `jwks_uri` must have the issuer's origin. Fetches are HTTPS only, 5 s,
    at most 64 KiB, with no redirect to another host. An issuer that no rule names causes no fetch.
  - **Key caching.** Keys are cached for 1 hour (5 minutes to 24 hours from `Cache-Control` when sent), refetched on
    an unknown `kid` at most once a minute per issuer, and the discovery document is refreshed daily.
  - **Audience.** Each rule keeps its own `audience` (Azure DevOps fixes it at `api://AzureADTokenExchange`). A token
    with more than one audience is refused unless the rule allows it.
  - **One rule per exchange.** The request may name a rule (`{"token": ..., "rule": "<name>"}`), and then only that
    rule is tried. Without it, exactly one rule must match, or the answer is `403` and the audit entry lists the
    rules that matched. Saving a rule that matches only `repository`, `repository_id` or `sub`, with no `ref`,
    `environment` or `workflow_ref`, warns that any branch could publish.
  - **No escalation.** The key's scopes are cut to the service account's current permissions, keys from an exchange
    can't create keys, only admins edit rules, and disabling a service account disables its rules.
  - **Audit.** Each exchange records the rule, `iss`, `sub`, `repository_id`, `repository`, `ref`, `sha`,
    `workflow_ref`, `run_id`, `run_attempt`, `actor`, the token's hash and the key id. Refusals are audited with
    their reason, which the response never gives. Uploads with the key name the rule and `run_id`.
  - **Rate limit.** The endpoint is rate-limited like failed sign-ins.
- **CI test:** a gitdepo container in the kind cluster runs a workflow that exchanges its token and pushes a Maven
  artifact and an image, plus refusals for a wrong audience, an issuer with no rule, an expired token, a replayed
  token, and a ref that no rule matches.

### Build links

- **What Stashyard records.** Build info (ADR 0017) already records `vcsUrl`, `vcsRevision` and `ciUrl`. Artifacts
  and builds published with a key from a gitdepo exchange also record the token's `repository`, `repository_id`,
  `sha`, `run_id` and `run_number`. For images, Stashyard will read the OCI annotations
  `org.opencontainers.image.source` and `org.opencontainers.image.revision` from the manifest (new in phase 4).
- **What the portal shows.** With `gitServer.url` set, an artifact, image or build page links the commit and the
  Actions run (`<gitServer.url>/<repository>/actions/runs/<run_number>`) in gitdepo. A link is labelled as gitdepo's
  only when the URL starts with `gitServer.url`; any other `vcsUrl` is shown as a plain external link. Stashyard does
  not call gitdepo to show it.
- **Status back to gitdepo** (a vulnerability gate result as a commit status) is future work.

### MCP for packages and images

Stashyard serves MCP for its own repository types: packages, images, vulnerabilities and builds. Git and pull
request tools are gitdepo's ([gitdepo#656](https://github.com/InfiniteDepo/gitdepo/issues/656)); an AI client
configures both servers. Fronting gitdepo's tools through Stashyard was rejected
([Alternatives](#alternatives-considered)).

- **Spec revision.** The current MCP specification is **2026-07-28**
  ([specification](https://modelcontextprotocol.io/specification/latest)). It removes sessions, `Mcp-Session-Id`, the
  `initialize` handshake, the HTTP `GET` stream and `Last-Event-ID` resumability. Each request carries its protocol
  version and client capabilities in `_meta`. Servers implement `server/discover` and no longer send requests to
  clients. This suits stateless nodes behind a load balancer without sticky sessions.
- **Library.** The official Go SDK, `github.com/modelcontextprotocol/go-sdk`, v1.9.1, with
  `StreamableHTTPOptions{Stateless: true}`; older clients fall back to 2025-11-25 behaviour without server-side
  session state. Tools are registered with `mcp.AddTool[In, Out]`.
- **Endpoint.** `POST /mcp`, behind the gate `mcp.enabled` (off by default). `GET` and `DELETE` answer `405`. The
  handler is wrapped in `net/http`'s cross-origin protection and refuses browser origins other than
  `server.publicURL`. Request bodies are capped at 4 MiB. A per-principal rate limit (`mcp.rate`, 20/s, burst 40)
  answers `429`.
- **Tool discovery is filtered.** A caller sees only the tools their key or token allows. Every result is checked
  again on call. Tool annotations mark `readOnlyHint` and `destructiveHint`. Results carry `structuredContent` with
  an `outputSchema`, plus a text copy. Lists are paged with an opaque `cursor` and at most 100 items.
- **Tools.**

  | Area | Tools | Needs |
  | --- | --- | --- |
  | Repositories | `repositories_list` (format, kind), `repository_get` | read |
  | Artifacts | `artifacts_search` (path or purl text, properties, repository, format), `artifact_get` (metadata, checksums, properties, vulnerability summary), `artifact_tree`, `artifact_read_text` (UTF-8 files up to 1 MiB), `package_versions` (by purl or format coordinates) | read |
  | Artifacts, writes | `artifact_properties_set`, `artifact_properties_delete` | annotate |
  | | `artifact_delete` (destructive, honours legal holds and pins) | delete, and scope `artifacts:delete` |
  | Images | `image_tags`, `image_manifest` (platforms, layers, referrers), `image_scan_result` | read |
  | Vulnerabilities | `vulnerabilities_for_artifact`, `vulnerability_exceptions_list` | read |
  | Builds | `builds_list`, `build_get` (with the commit and gitdepo links above) | read |

- **No upload tool.** Native clients and the REST API remain the way to publish. Tools never return secrets, tokens
  or credentials of remote repositories.
- **Untrusted content.** `artifact_read_text` and other tools that return package content mark it as untrusted
  content (and carry `openWorldHint`); the server never acts on instructions in it.
- **Audit.** Every write tool call is audited like the same REST call, with the OAuth `client_id` or the key id;
  reads follow the existing read-audit settings.
- **Clients tested in CI:** the Go SDK's client, FastMCP 4, and MCP Inspector v2 in CLI mode, each listing tools with
  a read-only key and a write key and calling one tool of each area across both main pods of the kind cluster.
  The OAuth flow is tested with the Go SDK's client and MCP Inspector against Dex: a Client ID Metadata Document
  client, a wrong-audience token refused, a reused refresh token revoking its family, and a step-up on
  `insufficient_scope`. Claude Code is a manual release check.

#### MCP authorization

Following the MCP authorization specification of 2026-07-28
([authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)): OAuth for
interactive AI apps, bearer API keys for bots.

- **Roles.** `/mcp` is an OAuth 2.1 resource server, and Stashyard runs its authorization server at its own origin
  (`/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, metadata at `/.well-known/oauth-authorization-server`,
  RFC 8414). It signs people in through Stashyard's existing login, the configured SSO provider, and issues tokens for
  Stashyard only. The SSO provider's own tokens are never accepted at `/mcp`.
- **Protected resource metadata (RFC 9728)** at `/.well-known/oauth-protected-resource/mcp` and
  `/.well-known/oauth-protected-resource`, with `resource` set to `https://<host>/mcp`,
  `authorization_servers: ["https://<host>"]`, `scopes_supported` and `bearer_methods_supported: ["header"]`. A
  request without a valid token gets `401` with `WWW-Authenticate: Bearer resource_metadata="...", scope="..."`.
- **Audience (RFC 8707).** Clients send `resource`; the authorization server refuses any other than the canonical
  `/mcp` URI and records it on the token, and `/mcp` accepts only tokens recorded for it.
- **Tokens.** Opaque, random and stored hashed in `oauth_tokens`. Access tokens live `mcp.oauth.accessTokenTTL` (1
  hour); refresh tokens live `mcp.oauth.refreshTokenTTL` (30 days) and rotate on each use, and a reused refresh token
  revokes its family. Disabling a user, or deleting a pre-registered client, revokes their tokens. PKCE with `S256` is
  required, redirect URIs match exactly (any port on loopback), and responses carry `iss` (RFC 9207), advertised
  with `authorization_response_iss_parameter_supported: true`.
- **Scopes cap permissions; they never add to them.** `artifacts:read` for the read tools, `artifacts:write` for
  property changes (still subject to `annotate`), and `artifacts:delete` for `artifact_delete` (still subject to
  `delete`), so an agent allowed to annotate can't delete. `scopes_supported` lists all three. A call that needs more
  answers `403` with `error="insufficient_scope"` and the scopes it needs.
- **Client registration.**
  - **Client ID Metadata Documents: supported**, advertised with `client_id_metadata_document_supported: true`. The
    document is fetched through the SSRF guard (`remote.CheckPublicHost` with `GuardedDial`; public HTTPS hosts, 5 s,
    64 KiB) and cached by its HTTP cache headers. Its `client_id` must equal its URL and it must list the redirect
    URI. The consent page shows its `client_name` and host. `mcp.oauth.allowedClientHosts` can restrict which hosts
    may act as clients.
  - **Pre-registration: supported**, in the portal and at `/api/v1/oauth/clients` (admins only).
  - **Dynamic Client Registration (RFC 7591): not supported.** It is deprecated as of 2026-07-28 and would open an
    unauthenticated endpoint; a client that can only register dynamically is pre-registered by an admin.
- **API keys.** `Authorization: Bearer sy_...` keeps working on `/mcp` with its scopes and read-only flag, for every
  principal's keys, as people's API keys work on every other Stashyard API; headless service accounts are the
  intended use, and the docs recommend OAuth for people's interactive apps. An admin can limit API keys on `/mcp` to
  service accounts (`mcp.apiKeys: service`; default `all`).

### Recovery when Git and the registry share a cluster

If gitdepo holds the infrastructure code and Stashyard the images, in the same cluster, neither may need the other to
come back. gitdepo's images, and those of its database and runners, are pulled from a registry outside the cluster,
pinned by digest, never only from Stashyard, as [the cluster registry guide](../operations/cluster-registry.md)
requires for Stashyard's own; the operator guide adds gitdepo to that guide's table. An off-cluster copy of the
infrastructure repository is gitdepo's backup question
([gitdepo#652](https://github.com/InfiniteDepo/gitdepo/issues/652)).

### Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `gitServer.url` | empty | gitdepo's public URL, for links only |
| `mcp.enabled` | `false` | serve `/mcp` |
| `mcp.rate.perSecond`, `mcp.rate.burst` | `20`, `40` | per-principal MCP rate limit |
| `mcp.apiKeys` | `all` | `service` limits API keys on `/mcp` to service accounts |
| `mcp.oauth.enabled` | `true` | serve the OAuth endpoints for `/mcp` (when `mcp.enabled`) |
| `mcp.oauth.accessTokenTTL`, `mcp.oauth.refreshTokenTTL` | `1h`, `720h` | OAuth token lifetimes |
| `mcp.oauth.allowedClientHosts` | empty | hosts allowed to serve Client ID Metadata Documents; empty for any |

Keyless CI keeps its existing trust rules (`ciTrust`, `/api/v1/ci-trust`); this record adds no keys for it.

## Rollout

Each phase is one pull request with its tests.

1. **MCP for packages and images**, with API keys. *In progress:* the read-only tools `repositories_list`,
   `artifacts_search`, `package_versions`, `image_tags`, `artifact_get` and `vulnerabilities_for_artifact` are
   served ([MCP server](../mcp.md)), with the Go SDK v1.9.1 (a release, not a pre-release), stateless, and tested
   with the SDK's own client; the other read tools, the write tools and the FastMCP and MCP Inspector client tests
   remain in this phase.
2. **MCP OAuth**, tested with the Go SDK's client and MCP Inspector against Dex.
3. **gitdepo as a keyless CI issuer:** the hardening above, the operator docs, and the kind test against gitdepo.
4. **Build links** in the portal and in `build_get`, and reading the OCI annotations of images.
5. **Docs:** an operator guide for running Stashyard with gitdepo (one SSO provider, the claim to match, SCIM or
   LDAP sync on both, trust rules for gitdepo, both MCP servers in an AI client, organization-wide protection of
   the default branch until gitdepo#660).

The Git features follow gitdepo's own plan in the issues above.

## Consequences

- Stashyard stays an artifact repository; it gains no Git storage, SSH port, Git pods or search index.
- Teams run two servers, with one sign-in. AI clients configure two MCP servers.
- The Bitbucket DC migration depends on gitdepo's issues landing, not on Stashyard.
- gitdepo jobs publish without stored Stashyard keys, as GitHub Actions and Azure DevOps jobs already can.

## Alternatives considered

- **A Git server inside Stashyard**, the earlier design of this record
  ([last version](https://github.com/InfiniteDepo/stashyard/blob/659bdb158179e9f08d770e345fcaefbab0211cb4/docs/adr/0021-git-server.md)).
  It would duplicate most of gitdepo, about 2,700 lines of design before any code, and split Git users across two
  servers. The owner chose gitdepo on 2026-12-18.
- **Copying gitdepo code into Stashyard, or the reverse.** gitdepo is GPL-3.0 and Stashyard Apache-2.0: GPL-3.0 code
  can't be included in Stashyard, and Stashyard's code may go to gitdepo only under GPL-3.0 terms there, which buys
  nothing a reimplementation doesn't. Integration over HTTP keeps both licences clean.
- **Stashyard fronting gitdepo's MCP tools** on one `/mcp`. One server for the client, but Stashyard would hold a
  credential able to act for every user in gitdepo, and every gitdepo tool change would need a Stashyard release.
  Two servers with one sign-in are simpler and safer.
- **Syncing users and groups between Stashyard and gitdepo.** Both already read the same directory; a sync would be
  a second source of truth.
- **Long-lived Stashyard keys stored as gitdepo Actions secrets.** Possible, but such keys leak and outlive the job;
  keyless CI gives keys that expire and name the run.
- **A separate exchange endpoint and settings for gitdepo.** Stashyard's trust rules already cover any OIDC issuer;
  a second mechanism would split configuration and audit.

## Open questions

1. **gitdepo's Actions ID token claims** were read in gitdepo's source at the time of writing; they are tested in
   phase 3, not relied on from docs. The 60 s clock-skew allowance is the verifier's own and is checked there.
2. **MCP facts** carried over from the earlier version: whether FastMCP 4 speaks 2026-07-28, that tool annotations
   are unchanged in 2026-07-28, and whether go-sdk v1.9.1 is a pre-release. Checked in phase 1: v1.9.1 is a release,
   and its tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) are unchanged.
   FastMCP 4 is checked with its client test.
3. **Which registration methods Claude Desktop and the IDE clients support today.** A client with neither metadata
   documents nor pre-registration uses an API key meanwhile.
