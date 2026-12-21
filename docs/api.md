---
title: "REST API overview"
description: "Stashyard's REST API under /api/v1: API key and service account authentication, the stashyard CLI that wraps it, and the OpenAPI 3 document that describes it."
---
# REST API

Stashyard's management API is versioned under `/api/v1` and described by an OpenAPI 3 document,
[`api/openapi.yaml`](https://github.com/InfiniteDepo/stashyard/blob/main/api/openapi.yaml) in the repository. The
[API reference](api-reference.md) is generated from it, and you can load it into any OpenAPI viewer or client
generator. A test keeps it in step with the server: every `/api/v1` route the
server registers must be in the document, and every operation in the document must be served.

## Authentication

Send an API key as a bearer token (`Authorization: Bearer sy_...`) or with HTTP basic auth as the password. Create
keys in the portal's API keys page or with `POST /api/v1/tokens`, for yourself or for a
[service account](how-to/service-accounts.md) your group owns; they expire (one year at most by default). The
portal itself uses a session cookie, and state-changing requests with a session also need the CSRF header the
portal sends. See [users, API keys and permissions](configuration.md#users-api-keys-and-permissions).

```sh
curl -H "Authorization: Bearer $STASHYARD_TOKEN" https://registry.example.org/api/v1/repositories
```

`GET /api/v1/repositories` lists the repositories you may read. Administrators, and whoever may manage all of a
repository, get its full configuration; others get a reduced view: its name, format, kind, description,
`anonymousRead` and, for a virtual repository, only the members (and default deploy target) they may read.

## Errors

An error response is JSON with the message in `error`. A client error (4xx) about one field of the request also
names it in `field`, as a JSON path, so a client can show the message next to that field:

```json
{"error": "invalid repository: remote.url \"registry\" must be an absolute http or https URL", "field": "remote.url"}
```

Server errors (5xx) carry a fixed message, never internal details; the `X-Request-Id` response header names the
request in the server log.

## Command line

The `stashyard` binary wraps the common admin tasks against the same API: `stashyard login` saves an API key, then
`stashyard admin` manages repositories, users, groups, permissions, keyless CI trust rules, keys (yours and service
accounts') and the audit log (`stashyard admin help`),
and `stashyard apply -f <file>` applies [configuration as code](config-as-code.md). `stashyard build` records
build info and promotes builds (`stashyard build help`, and [build info and promotion](how-to/builds.md)). Every
command and flag is in the [CLI reference](cli.md).

A few `stashyard admin` commands work directly against the database and storage with the node configuration
instead of the API: `reset-password <user>` (break-glass access), `rewrap [-dry-run] [-batch-size N]` (move every
stored secret to the current master key, or with `-dry-run` report which keys they are sealed with) and `key-id`
(print the ID of a master key read from stdin) and `derivation-key` (print the derivation key of a master key
read from stdin, for `secrets.derivationKey`); see [Rotating the master key](how-to/rotate-master-key.md).

Package clients do not use this API: they talk to each format's own protocol under `/<format>/<repository>/`, as
the format pages describe.
