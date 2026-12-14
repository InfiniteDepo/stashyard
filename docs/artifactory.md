---
title: "Artifactory-compatible API and JFrog CLI"
description: "Point the JFrog CLI and Artifactory scripts at Stashyard: the /artifactory API subset, jf c add, setup-jfrog-cli, keys, aliases and the differences from JFrog."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Artifactory-compatible API and JFrog CLI

Stashyard can answer part of JFrog Artifactory's REST API under `/artifactory/`, so the JFrog CLI (`jf`), the
`setup-jfrog-cli` GitHub Action and scripts written for Artifactory can move to Stashyard with a new URL and key.
The subset is being rolled out in steps ([ADR 0020](adr/0020-artifactory-api.md)). **Today it covers connecting
(`jf c add`, `jf rt ping`) and listing repositories; uploads, downloads, searches and properties are planned.** This
page lists exactly what answers now and keeps that list current as each step ships.

It is off by default. Native clients (`docker`, `npm`, `mvn`, `pip` and the rest) do not need it: they use each
format's own path, `/<format>/<repo>/` ([formats](formats/generic.md)).

## Turn it on

Set one variable on every node and restart them one at a time. `server.publicURL` must be set, because answers carry
absolute URLs ([configuration](configuration.md#artifactory-compatible-api)):

```sh
STASHYARD_ARTIFACTORY_ENABLED=true
```

In the Helm chart, put it under `env` (the values file has a commented example). While it is off, every path under
`/artifactory/` answers the same plain `404` as any unknown path.

## Connect the JFrog CLI

Create a Stashyard API key (`sy_...`) in the portal (**API keys**) or with `POST /api/v1/tokens`, then add the server
with the `/artifactory/` URL. A key is the recommended credential: it can be scoped and given an expiry
([API keys](configuration.md#users-api-keys-and-permissions)).

```sh
jf c add stashyard --artifactory-url https://registry.example.org/artifactory/ \
  --access-token "$STASHYARD_KEY" --interactive=false
jf rt ping --server-id stashyard     # OK
```

`jf` warns that the key is "not a valid JWT, probably a reference token"; that is expected, and harmless.

Other ways to authenticate:

| `jf c add` options | Sent as | Notes |
| --- | --- | --- |
| `--access-token sy_...` | `Authorization: Bearer sy_...` | Recommended. |
| `--user owner --password sy_... --basic-auth-only --enc-password=false` | Basic, with the key as the password | For tools that only do Basic. The user name is not checked against the key's owner. |
| `--user owner --password <password> --basic-auth-only --enc-password=false` | Basic, with a local or LDAP password | Works, with lockout as at sign-in, but every request checks the password: prefer a key. |
| (scripts) `X-JFrog-Art-Api: sy_...` | An API key | Only `sy_` keys; ignored when `Authorization` is also sent. |

`--basic-auth-only` is needed with a password because otherwise `jf` asks `api/security/token` for a token, which
is planned, not available yet. `--enc-password=false` is needed because Stashyard has no
`api/security/encryptedPassword`. JFrog API keys (`AKCp...`) and JFrog access tokens (JWTs) are refused with `401`,
saying to create a Stashyard key: Stashyard cannot verify them. Anonymous access works as elsewhere: repositories
open to anonymous read are listed without credentials.

## setup-jfrog-cli in GitHub Actions

Pass the URL and a key as secrets. Until build-info publishing is available, turn the automatic publish off:

```yaml
- uses: jfrog/setup-jfrog-cli@v4
  env:
    JF_URL: https://registry.example.org
    JF_ACCESS_TOKEN: ${{ secrets.STASHYARD_KEY }}
  with:
    disable-auto-build-publish: true
- run: jf rt ping
```

`JF_URL` is the platform URL; `jf` adds `/artifactory/` itself. The action's OIDC sign-in
(`oidc-provider-name`) needs `/access/api/v1/oidc/token`, which is planned; use a key meanwhile, or Stashyard's
own [keyless CI](configuration.md#keyless-ci) with each format's client. This workflow is not yet run in
Stashyard's CI; `jf c add` and `jf rt ping` are, with each way of authenticating above.

## Repository keys and aliases

An Artifactory key is a Stashyard repository name, matched exactly. Local, remote and virtual repositories map one
to one. A remote's cached content is addressed as `<remote>-cache`, as in Artifactory, unless a repository really
has that name.

Pipelines that use keys you do not want as names (`libs-release-local`, or keys with capitals) can keep them with
aliases:

```sh
STASHYARD_ARTIFACTORY_ALIASES=libs-release-local=maven-releases,Libs-Snapshot=maven-snapshots
```

An answer names the key the client used. The rules aliases must follow, and the checks at startup, are in
[configuration](configuration.md#artifactory-compatible-api).

A repository the caller may not read answers exactly like one that does not exist, whatever key or alias is used:
`404` with the same body to a signed-in caller, and `401` asking for credentials to an anonymous one. Its name does
not show through the repositories the caller can read either: a virtual repository lists only the members the
caller can read, and a remote whose upstream is a repository of this server shows no `url` unless the caller can
read that repository. Once uploads and deletes ship, `403` will appear only when the caller can read the repository
but lacks the action (deploy, delete or annotate). This differs from `/api/v1` on purpose: Artifactory clients probe
paths blindly.

## Endpoints

### Available now

| Endpoint | Answer |
| --- | --- |
| `GET`/`HEAD /artifactory/api/system/ping` | `OK`, as `text/plain`. Anonymous allowed. |
| `GET`/`HEAD /artifactory/api/system/version` | `{"version":"7.90.0","revision":"stashyard-<version>","addons":[],"license":""}`. The version is `artifactory.version`. |
| `GET`/`HEAD /artifactory/api/v1/uploads/config` | `{"supported":false}`, so `jf` never tries multipart uploads. |
| `GET`/`HEAD /artifactory/api/repositories[?type=&packageType=&limit=&offset=]` | The repositories the caller can read: `key`, `type` (`LOCAL`, `REMOTE`, `VIRTUAL`), `description`, `url` (the repository's address under `/artifactory/`) and `packageType`. |
| `GET`/`HEAD /artifactory/api/repositories/<key>` | `key`, `rclass`, `packageType`, `description`, the upstream `url` of a remote (without credentials or query), and a virtual's `repositories` and `defaultDeploymentRepo` (only those the caller can read). Never credentials or other secrets. |

A remote's upstream is recognised as a repository of this server only when its host is the host of
`server.publicURL`. A remote that reaches this server by another name (an internal service name, `localhost` or an
IP address) shows its upstream `url` to anyone who can read the remote, including the name of the repository it
points at, even one the caller cannot read. Point such remotes at the public URL, or give their readers access to
the repository behind them.

Package types follow the JFrog CLI's names: `apt` is `debian`, `apk` is `alpine` and `rubygems` is `gems`; Maven
repositories also match `packageType=gradle`. `ansible`, `huggingface` and `pub` report
their own names.

### Planned

In the order they ship ([ADR 0020, Rollout](adr/0020-artifactory-api.md#rollout)):

1. Deploy, download, `HEAD` and delete of files (`jf rt upload`), with checksum headers, checksum deploy and matrix
   properties.
2. The storage API: file and folder info, `?list`, and properties.
3. AQL (`jf rt download`, `jf rt search`, `jf rt delete`, `jf rt set-props`).
4. Artifact, GAVC, property and checksum searches.
5. The `setup-jfrog-cli` workflow and Gradle and Maven plugin tests in CI.
6. Then build-info publishing, `api/security/token`, multi-valued properties, copy and move, and OIDC sign-in.

Every other path under `/artifactory/` answers `404` with `{"errors":[{"status":404,"message":"not found: no such
resource"}]}` today, including `GET /artifactory/<repo>/<path>`.

### Downloads of other formats will be cache-only

When file downloads ship, `GET /artifactory/<repo>/<path>` will delegate to the repository's handler for `generic`
and `maven`. For every other format it will serve only what is stored: files in local repositories and files a
remote has already cached. It will not fetch from a remote's upstream. A file not yet cached will answer `404` with
"not cached; fetch it through /<format>/<repo>/ first". Fetch through the format's own path (`/npm/<repo>/`,
`/pypi/<repo>/` and so on), as the native clients do, and the file is then available here too.

## Known differences from Artifactory

| Area | Artifactory | Stashyard |
| --- | --- | --- |
| Credentials | Passwords, API keys, access tokens (JWT) | Stashyard keys (`sy_...`) and passwords; JFrog keys and tokens are refused |
| `jf c add` with a password | Encrypts it, then mints a token | Needs `--basic-auth-only --enc-password=false` until `api/security/token` ships |
| Errors | `{"errors":[{"status","message"}]}` | The same shape, under `/artifactory/` only; `/api/v1` keeps its own |
| Hidden repositories | `403` or `404`, depending on the call | Always the same as missing: `404`, or `401` when anonymous |
| Repository create, update, delete | REST API | Not here: use [config as code](config-as-code.md), `/api/v1` or the [Terraform provider](terraform-provider.md) |
| Users, groups, permissions, replication | REST API | Not here, by design: the models differ ([ADR 0020](adr/0020-artifactory-api.md)) |
| Per-format API paths (`api/npm`, `api/docker`, ...) | Yes | No: native clients use `/<format>/<repo>/` |
| Multipart upload, archive explode | Yes | No; a single `PUT` already streams |
| Prefix | `/artifactory` | `/artifactory`, fixed |
| Cookies | Web UI sessions | Ignored under `/artifactory/`, which closes off cross-site requests |

JFrog and Artifactory are trademarks of JFrog Ltd. They are used here only to identify those products; Stashyard is
not affiliated with or endorsed by JFrog.
