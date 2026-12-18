---
title: "0021. Git on gitdepo, with Stashyard integration and MCP for packages and images"
description: "ADR 0021: Stashyard does not host Git. gitdepo is the Git server; Stashyard integrates with it through SSO, CI token exchange and build links, and serves MCP for packages and images."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# 0021. Git on gitdepo, with Stashyard integration and MCP for packages and images

- Status: proposed
- Date: 2026-12-16, updated 2026-12-18 (Git moved to gitdepo)

## Summary

Issue #118 asked for a Git server with pull requests and a Bitbucket Data Center compatible API, to replace Bitbucket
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
  2. **CI token exchange:** a gitdepo Actions job swaps its OIDC ID token for a short-lived Stashyard key, so no
     long-lived Stashyard secret is stored in gitdepo;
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
| Projects, repositories, permissions, HTTPS and SSH, users, groups, SSO, audit | Already there (organizations, projects, teams, groups, audit log) |
| Branch protection, approval rules, code owners, required builds | Already there |
| Pull requests with reviews, comments, merge strategies and auto-merge | Already there |
| Tasks and the "all tasks resolved" merge check | [gitdepo#234](https://github.com/InfiniteDepo/gitdepo/issues/234) |
| Needs-work, merge vetoes, `refs/pull-requests/<n>/from`, rescoping, outdated comments, optimistic version, bot badge, Bitbucket merge-strategy ids | [gitdepo#654](https://github.com/InfiniteDepo/gitdepo/issues/654) |
| Kubernetes HA, one volume per project, project Git pods, controller with a namespaced Role, scale to zero, NFSv4.1 hardening, repository lock lease, PgBouncer, sizing for 200 projects and 60,000 repositories | [gitdepo#651](https://github.com/InfiniteDepo/gitdepo/issues/651), with [#23](https://github.com/InfiniteDepo/gitdepo/issues/23) and [#41](https://github.com/InfiniteDepo/gitdepo/issues/41) |
| Per-project snapshots, incremental bundles, pull request exports, secret removal, and the open off-cluster recovery copy question | [gitdepo#652](https://github.com/InfiniteDepo/gitdepo/issues/652), with [#26](https://github.com/InfiniteDepo/gitdepo/issues/26) |
| Bitbucket DC REST API 1.0 subset shaped as 10.2, and Bitbucket-style webhooks | [gitdepo#653](https://github.com/InfiniteDepo/gitdepo/issues/653) |
| `rules.yaml` read from the target branch, and the `devsensei.yaml` converter | [gitdepo#655](https://github.com/InfiniteDepo/gitdepo/issues/655) |
| MCP for Git and pull requests, with OAuth and access tokens | [gitdepo#656](https://github.com/InfiniteDepo/gitdepo/issues/656) |
| Code search: permission filtering in the engine, RE2 guards, search pods, reindex and purge, API and MCP | [gitdepo#657](https://github.com/InfiniteDepo/gitdepo/issues/657), with [#559](https://github.com/InfiniteDepo/gitdepo/issues/559), [#560](https://github.com/InfiniteDepo/gitdepo/issues/560) and [#268](https://github.com/InfiniteDepo/gitdepo/issues/268) |
| The full Bitbucket DC importer | [gitdepo#658](https://github.com/InfiniteDepo/gitdepo/issues/658), with [#543](https://github.com/InfiniteDepo/gitdepo/issues/543) |

Each gitdepo issue links the section of the earlier design it carries, so the research behind it (Azure Files and
EFS parameters, Bitbucket's API shapes, the MCP authorization rules) is kept.

### One sign-in

- Stashyard (ADR 0011) and gitdepo sign people in through the **same OIDC or SAML provider**, and both take group
  membership from the same directory. Stashyard does not sync users or groups to gitdepo, nor the reverse.
- Usernames match when both use the same claim (`preferred_username`, or the directory account name); the operator
  guide says which claim to set on each side.
- Disabling a person in the directory disables them in both, each on its own next sign-in or directory sync.

### CI token exchange

A gitdepo Actions job that publishes to Stashyard gets a short-lived Stashyard key from its own OIDC ID token, so no
Stashyard API key is stored as a gitdepo secret.

- **The job's token.** gitdepo issues ID tokens to jobs that ask for them, signed by gitdepo, with issuer
  `https://<gitdepo>/api/actions`, discovery at `/api/actions/.well-known/openid-configuration`, and claims like
  GitHub's: `sub`, `repository`, `repository_owner`, `ref`, `ref_type`, `ref_protected`, `sha`, `workflow_ref`,
  `environment`, `event_name`, `actor`, `run_id`. The job asks for audience `https://<stashyard>`.
- **The exchange.** `POST /api/v1/auth/oidc/exchange` with the ID token (form field `token`) returns a Stashyard API
  key that expires after `ci.exchange.ttl` (default 1 hour, at most 6 hours), shown once and never stored in plain
  text.
  - Stashyard accepts only issuers an admin lists (`ci.oidcIssuers`), fetches their discovery document and keys
    through the existing SSRF guard (HTTPS, public or explicitly allowed hosts), and caches the keys by their HTTP
    cache headers.
  - It checks the signature, `iss`, `aud` (its own public URL only), `exp`, `nbf` and `iat`, allowing 60 s of skew.
- **Trust policies decide what the key may do.** An admin-managed policy matches claims and grants a service account
  and key scopes:

  | Field | Meaning |
  | --- | --- |
  | `issuer` | one of `ci.oidcIssuers` |
  | `match` | exact or glob values for claims, for example `repository: ENG/api`, `ref: refs/heads/main`, `ref_protected: "true"` |
  | `serviceAccount` | the Stashyard service account the key belongs to, so audit names it |
  | `repositories`, `readOnly` | the key's scopes, as for any API key (ADR 0011), never more than the service account has |

  No matching policy, or more than one, answers `403` with no detail about policies. Every exchange is audited with
  the issuer, `sub`, `repository`, `ref`, `run_id` and the policy that matched.
- **The same endpoint serves any OIDC CI issuer** (GitHub Actions, GitLab, Jenkins with an OIDC plugin) once listed;
  gitdepo is the first one tested.
- **CI test:** a gitdepo container in the kind cluster runs a workflow that exchanges its token and pushes a Maven
  artifact and an image, plus refusals for a wrong audience, an unlisted issuer, an expired token and a ref that no
  policy matches.

### Build links

- **What Stashyard records.** Build info (ADR 0017) already records `vcsUrl` and `vcsRevision`; images carry the OCI
  annotations `org.opencontainers.image.source` and `org.opencontainers.image.revision`. Artifacts published with a
  token from the exchange also record the token's `repository`, `sha` and `run_id`.
- **What the portal shows.** With `gitServer.url` set, an artifact, image or build page links the commit and the
  Actions run in gitdepo. The link is a URL only; Stashyard does not call gitdepo to show it.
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
  | | `artifact_delete` (destructive, honours legal holds and pins) | delete |
  | Images | `image_tags`, `image_manifest` (platforms, layers, referrers), `image_scan_result` | read |
  | Vulnerabilities | `vulnerabilities_for_artifact`, `vulnerability_exceptions_list` | read |
  | Builds | `builds_list`, `build_get` (with the commit and gitdepo links above) | read |

- **No upload tool.** Native clients and the REST API remain the way to publish. Tools never return secrets, tokens
  or credentials of remote repositories.
- **Clients tested in CI:** the Go SDK's client, FastMCP 4, and MCP Inspector v2 in CLI mode, each listing tools with
  a read-only key and a write key and calling one tool of each area across both main pods of the kind cluster.
  Claude Code is a manual release check.

#### MCP authorization

Following the MCP authorization specification of 2026-07-28
([authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)): OAuth for
interactive AI apps, bearer API keys for bots.

- **Roles.** `/mcp` is an OAuth 2.1 resource server, and Stashyard runs its authorization server at its own origin
  (`/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, metadata at `/.well-known/oauth-authorization-server`,
  RFC 8414). It signs people in through Stashyard's existing login, the configured SSO provider, and issues tokens for
  Stashyard only. The SSO provider's own tokens are never accepted at `/mcp`.
- **Protected resource metadata (RFC 9728)** at `/.well-known/oauth-protected-resource/mcp` and
  `/.well-known/oauth-protected-resource`, with `resource` set to `https://<host>/mcp`. A request without a valid token
  gets `401` with `WWW-Authenticate: Bearer resource_metadata="...", scope="..."`.
- **Audience (RFC 8707).** Clients send `resource`; the authorization server refuses any other than the canonical
  `/mcp` URI and records it on the token, and `/mcp` accepts only tokens recorded for it.
- **Tokens.** Opaque, random and stored hashed in `oauth_tokens`. Access tokens live 1 hour; refresh tokens live 30
  days and rotate on each use, and a reused refresh token revokes its family. Disabling a user revokes their tokens.
  PKCE with `S256` is required, redirect URIs match exactly (any port on loopback), and responses carry `iss`
  (RFC 9207).
- **Scopes cap permissions; they never add to them.** `artifacts:read` for the read tools, `artifacts:write` for
  property changes and deletes (still subject to `annotate` and `delete`). A call that needs more answers `403` with
  `error="insufficient_scope"`.
- **Client registration.** Client ID Metadata Documents are supported (fetched through the SSRF guard, 5 s, 64 KiB;
  `mcp.oauth.allowedClientHosts` can restrict them), and admins can pre-register clients. Dynamic Client Registration
  (RFC 7591) is not supported: it is deprecated as of 2026-07-28 and would open an unauthenticated endpoint.
- **API keys.** `Authorization: Bearer sy_...` keeps working on `/mcp` with its scopes and read-only flag. An admin can
  limit API keys on `/mcp` to service accounts (`mcp.apiKeys: service`; default `all`).

### Recovery when Git and the registry share a cluster

If gitdepo holds the infrastructure code and Stashyard the images, in the same cluster, neither may need the other to
come back. gitdepo's own images and Stashyard's are pulled from an upstream registry or a node cache, never only from
Stashyard, as [the cluster registry guide](../operations/cluster-registry.md) already requires for Stashyard; and an
off-cluster copy of the infrastructure repository is gitdepo's backup question
([gitdepo#652](https://github.com/InfiniteDepo/gitdepo/issues/652)).

### Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `gitServer.url` | empty | gitdepo's public URL, for links only |
| `ci.oidcIssuers` | empty | issuers whose ID tokens may be exchanged; empty turns the exchange off |
| `ci.exchange.ttl` | `1h` | lifetime of an exchanged key, at most `6h` |
| `mcp.enabled` | `false` | serve `/mcp` |
| `mcp.rate` | `20/s`, burst 40 | per-principal MCP rate limit |
| `mcp.apiKeys` | `all` | `service` limits API keys on `/mcp` to service accounts |
| `mcp.oauth.allowedClientHosts` | empty | hosts allowed to serve Client ID Metadata Documents; empty for any |

Trust policies are managed in the portal and at `/api/v1/ci/trust-policies` (admins only).

## Rollout

Each phase is one pull request with its tests.

1. **MCP for packages and images**, with API keys.
2. **MCP OAuth**, tested with the Go SDK's client and MCP Inspector against Dex.
3. **CI token exchange and trust policies**, tested against gitdepo in the kind cluster.
4. **Build links** in the portal and in `build_get`.
5. **Docs:** an operator guide for running Stashyard with gitdepo (one SSO provider, the claim to match, issuers and
   trust policies, both MCP servers in an AI client).

The Git features follow gitdepo's own plan in the issues above.

## Consequences

- Stashyard stays an artifact repository; it gains no Git storage, SSH port, Git pods or search index.
- Teams run two servers, with one sign-in. AI clients configure two MCP servers.
- The Bitbucket DC migration depends on gitdepo's issues landing, not on Stashyard.
- CI no longer needs long-lived Stashyard keys, from gitdepo or any other OIDC CI.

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
- **Long-lived Stashyard keys stored as gitdepo Actions secrets.** It works today and stays possible, but such keys
  leak and outlive the job. The exchange gives keys that expire within the hour and name the run.

## Open questions

1. **gitdepo's Actions ID token claims** were read in gitdepo's source at the time of writing; they are tested in
   phase 3, not relied on from docs.
2. **MCP facts** carried over from the earlier version: whether FastMCP 4 speaks 2026-07-28, that tool annotations
   are unchanged in 2026-07-28, and whether go-sdk v1.9.1 is a pre-release. Checked in phase 1.
3. **Which registration methods Claude Desktop and the IDE clients support today.** A client with neither metadata
   documents nor pre-registration uses an API key meanwhile.
