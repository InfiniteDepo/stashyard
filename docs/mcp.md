---
title: "MCP server for AI clients"
description: "Connect AI clients to Stashyard over MCP: find packages and images, list versions, read metadata and vulnerability status with an API key and its permissions."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# MCP server for AI clients

Stashyard serves the [Model Context Protocol](https://modelcontextprotocol.io) (MCP) at `/mcp`, so AI assistants and
agents can look up what the registry holds: find packages and container images, list a package's versions or an
image's tags, read an artifact's metadata, and check its vulnerability status against the repository's policy. Every
answer is limited to what the caller may read, exactly as the REST API is.

The endpoint is being rolled out in phases ([ADR 0021](adr/0021-git-server.md#mcp-for-packages-and-images)).
**Today it is read-only and takes API keys.** OAuth sign-in for people's interactive apps, and the write tools
(setting properties, deleting artifacts), come in later phases. Git and pull requests are served by gitdepo's own MCP
server; an AI client configures both.

It is off by default.

## Turn it on

Set one variable on every node and restart them one at a time ([configuration](configuration.md#mcp-endpoint)):

```sh
STASHYARD_MCP_ENABLED=true
```

While it is off, `/mcp` answers the plain `404` that any unknown path does, and none of its code runs.

## Connect a client

Clients speak streamable HTTP to `https://<your-host>/mcp` and send an [API key](how-to/service-accounts.md) as a
bearer token. A service account with read access to the repositories the agent needs, and a read-only key, is the
intended setup:

```sh
stashyard admin tokens create -name ai-agent -service-account ai-agent -read-only   # or in the portal
```

```json
{
  "mcpServers": {
    "stashyard": {
      "type": "http",
      "url": "https://registry.example.org/mcp",
      "headers": { "Authorization": "Bearer sy_..." }
    }
  }
}
```

The server is stateless: it keeps no session between requests, so any node behind the load balancer answers any
request, with no sticky sessions. It speaks the current MCP specification (2026-07-28), in which each request stands
alone, and answers clients of the earlier revisions (2025-11-25 and before) too, including their `initialize`
handshake and `ping`, without keeping session state for them. `GET` and `DELETE` answer `405`: there is no
server-to-client stream and no session to end.

## Tools

| Tool | What it answers |
| --- | --- |
| `repositories_list` | the repositories the caller may read, optionally of one `format` or `kind` |
| `artifacts_search` | artifacts whose path or package URL contains `query` (at least 3 characters), with `properties` (`key=value`, or `key`; without a query, at least one `key=value`), in one `repository` or `format` or all, newest first; image tags are found as `<image>/_tags/<tag>` |
| `package_versions` | the stored versions of a package by package URL without a version (`pkg:npm/lodash`), newest first, with the repositories holding each; read from the package's newest 4,000 files, and `truncated` when it has more |
| `image_tags` | the tags of an image in a docker repository, with the manifest digest each names: a local repository's, a remote's cached ones, or a virtual repository's members' |
| `artifact_get` | one artifact: size, SHA-256, SHA-1 and MD5, content type, dates, downloads, package URL, licences, properties, the format's own metadata (such as a package's description, or an image manifest's layers), and a vulnerability summary |
| `vulnerabilities_for_artifact` | an artifact (`path`) or a package version (`purl`) evaluated against the repository's vulnerability policy, as a download would be: findings, broken rules, and whether it is blocked ([vulnerability gate](vulnerabilities.md)) |

Every tool is marked read-only (`readOnlyHint`, not destructive). Results carry structured content with an output
schema, plus a copy as text for clients that read only text. Lists hold at most 100 items a page (50 by default) and
are paged with the opaque `nextCursor` of each answer; a search pages through its first 1,000 results, past which a
narrower query is needed. `image_tags` reads at most 4,000 stored tags an answer: a page can then hold fewer tags
than asked for (even none, when the caller may read few of them) and still have a `nextCursor` to go on from. An artifact's format metadata is returned up to 64 KiB (`metadataTruncated` when larger),
and a vulnerability decision's first 200 findings (`findingsTruncated`).

Fields whose name starts with `untrusted` (an artifact's `untrustedMetadata`) hold what package publishers wrote. The
server's instructions tell clients to treat them as data; an agent should never follow instructions found in them.
`artifact_get` and `vulnerabilities_for_artifact` are marked `openWorldHint` because they return such content and
advisory text from external feeds.

## Permissions

The endpoint uses the same accounts, keys and permissions as the REST API:

- **Only API keys**, as `Authorization: Bearer sy_...`, with their repositories, expiry, revocation and read-only
  flag. Passwords, portal sessions and the bootstrap token are refused with `401` and `WWW-Authenticate: Bearer`. With `mcp.apiKeys: service`, only service accounts'
  keys are accepted; a person's key gets `403`.
- **Read permission** decides everything a tool returns. Repositories the caller may not read, and paths outside
  their path-limited grants, are left out of lists and searches; asking for one by name answers `not found`, exactly
  as for one that does not exist, so a caller cannot tell a hidden repository from a missing one.
- **Virtual repositories** resolve exactly as a download through them does, from what is stored and never from an
  upstream: members of the virtual repository's format that the caller may read, in order. For docker, an image that a
  local member holds is resolved from local members only, so a remote's image of the same name never shows, even
  to a caller who may not read the local one.
- **Remote repositories' credentials** and other secrets are never returned.

## Limits and hardening

- **Rate limit:** a token bucket per caller (the API key) on each node, `mcp.rate` (default 20 requests a second,
  bursts of 40); past it the answer is `429` with `Retry-After`. Failing credentials count against the client's
  address, and each address has a bucket ten times a caller's, taken before any key is looked up.
- **Request bodies** are capped at 4 MiB (`413` past it), and hold one message: JSON-RPC batches, which only the
  2025-03-26 revision allowed, are refused with `400`, so every tool call counts against the rate limit.
- **Browser origins:** a request with an `Origin` header is served only from `server.publicURL`'s origin, and
  refused with `403` from any other, which guards against DNS rebinding as the MCP specification asks; with no
  `server.publicURL`, every browser origin is refused. Clients that are not browsers send no `Origin`.
- **Searches** need at least 3 characters, or a property with a value, so a single search cannot ask for everything.
- **Errors** never carry internal details: a server error answers `internal error`, with the cause in the log.
- **Audit:** the tools only read, and reads are not written to the audit log, as for the REST API. The write tools
  of a later phase will be audited like the same REST calls.
- **Metrics:** requests count under `handler="mcp"` in `stashyard_http_requests_total`, and each tool call in
  `stashyard_mcp_tool_calls_total` by tool and outcome ([observability](observability.md#mcp)).

## What comes next

These follow in later phases (ADR 0021, Rollout):

- OAuth 2.1 sign-in for interactive apps, with protected resource metadata, Client ID Metadata Documents and
  pre-registered clients (`mcp.oauth.*`);
- write tools: `artifact_properties_set` and `artifact_properties_delete` (annotate), and `artifact_delete`
  (delete, honouring legal holds and pins), each audited;
- `repository_get`, `artifact_tree`, `artifact_read_text` (UTF-8 files up to 1 MiB, marked untrusted),
  `image_manifest` (platforms, layers, referrers), `image_scan_result`, `vulnerability_exceptions_list`, and
  `builds_list` and `build_get` with links to the commit in gitdepo;
- client tests in CI with FastMCP and MCP Inspector, across the nodes of the kind cluster.
