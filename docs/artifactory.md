---
title: "Artifactory-compatible API and JFrog CLI"
description: "Point the JFrog CLI and Artifactory scripts at Stashyard: the /artifactory API subset, jf c add, setup-jfrog-cli, keys, aliases and the differences from JFrog."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Artifactory-compatible API and JFrog CLI

Stashyard can answer part of JFrog Artifactory's REST API under `/artifactory/`, so the JFrog CLI (`jf`), the
`setup-jfrog-cli` GitHub Action and scripts written for Artifactory can move to Stashyard with a new URL and key.
The subset is being rolled out in steps ([ADR 0020](adr/0020-artifactory-api.md)). **Today it covers connecting
(`jf c add`, `jf rt ping`), listing repositories, and deploying, downloading and deleting files (`jf rt upload`, and
plain `GET`, `PUT` and `DELETE` from scripts). `jf rt download` and `jf rt delete`, searches and the storage and
properties APIs are planned.** This page lists exactly what answers now and keeps that list current as each step
ships.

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
[configuration](configuration.md#artifactory-compatible-api). The key `api` is reserved: `/artifactory/api/` holds
the API's endpoints. While the API is on, no repository can be created with that name, and a node refuses to start
while one exists (created while the API was off): rename it, and give it an alias if clients must keep the key.

A repository the caller may not read answers exactly like one that does not exist, whatever key or alias is used:
`404` with the same body to a signed-in caller, and `401` asking for credentials to an anonymous one. Its name does
not show through the repositories the caller can read either: a virtual repository lists only the members the
caller can read, and a remote whose upstream is a repository of this server shows no `url` unless the caller can
read that repository. The same goes for files: `GET`, `PUT` and `DELETE` of a path the caller may not read (in a
repository it may not read, or outside the paths it may) answer exactly as for a repository that does not exist.
`403` appears only when the caller can read the target but lacks the action (deploy or delete). This differs from
`/api/v1` on purpose: Artifactory clients probe paths blindly.

## Endpoints

### Available now

| Endpoint | Answer |
| --- | --- |
| `GET`/`HEAD /artifactory/api/system/ping` | `OK`, as `text/plain`. Anonymous allowed. |
| `GET`/`HEAD /artifactory/api/system/version` | `{"version":"7.90.0","revision":"stashyard-<version>","addons":[],"license":""}`. The version is `artifactory.version`. |
| `GET`/`HEAD /artifactory/api/v1/uploads/config` | `{"supported":false}`, so `jf` never tries multipart uploads. |
| `GET`/`HEAD /artifactory/api/repositories[?type=&packageType=&limit=&offset=]` | The repositories the caller can read: `key`, `type` (`LOCAL`, `REMOTE`, `VIRTUAL`), `description`, `url` (the repository's address under `/artifactory/`) and `packageType`. |
| `GET`/`HEAD /artifactory/api/repositories/<key>` | `key`, `rclass`, `packageType`, `description`, the upstream `url` of a remote (without credentials or query), and a virtual's `repositories` and `defaultDeploymentRepo` (only those the caller can read). Never credentials or other secrets. |
| `GET`/`HEAD /artifactory/<key>/<path>` | The file, with `X-Checksum-Sha256`, `X-Checksum-Sha1` and `X-Checksum-Md5` (sha1 and md5 once known for older files), `ETag` and `Range` as on the native path. See [Files](#files). |
| `PUT /artifactory/<key>/<path>[;key=value...]` | Deploys a file to a `generic` or `maven` repository; `201` with the deploy JSON. Checksum deploy, checksum verification and matrix properties are described under [Files](#files). |
| `DELETE /artifactory/<key>/<path>` | Deletes a file, or every file under a folder (at most `artifactory.folderDelete.maxFiles`, 10,000), from a `generic` or `maven` local repository; `204`. |

A remote's upstream is recognised as a repository of this server only when its host is the host of
`server.publicURL`. A remote that reaches this server by another name (an internal service name, `localhost` or an
IP address) shows its upstream `url` to anyone who can read the remote, including the name of the repository it
points at, even one the caller cannot read. Point such remotes at the public URL, or give their readers access to
the repository behind them.

Package types follow the JFrog CLI's names: `apt` is `debian`, `apk` is `alpine` and `rubygems` is `gems`; Maven
repositories also match `packageType=gradle`. `ansible`, `huggingface` and `pub` report
their own names.

### Files

`GET`, `HEAD`, `PUT` and `DELETE` of `/artifactory/<key>/<path>` go through the same code as the format's own path,
`/<format>/<repo>/<path>`, for `generic` and `maven` repositories: the same handler, so the version policy, overwrite
rules, upload size limits, quotas, the vulnerability gate, Maven metadata, replication, metrics and the audit log
all apply as they do there. Audit entries of requests made here carry `"api": "artifactory"` in their details.

- **Download** (`GET`, `HEAD`). A `generic` or `maven` repository answers as on its native path: a remote fetches
  from its upstream, a virtual searches its members. A remote's cache, `<remote>-cache`, serves only what is
  cached. **Every other format is cache-only**: files in local repositories and files a remote has already cached,
  never fetched from an upstream. A file not yet cached answers `404` with "not cached; fetch it through
  /<format>/<repo>/ first": fetch it through the format's own path (`/npm/<repo>/`, `/pypi/<repo>/` and so on), as the
  native clients do, and it is then available here too. A folder has no content here (`404`); listings come with the
  storage API.
- **Deploy** (`PUT`), to `generic` and `maven` repositories only (local, or virtual with a default deployment
  repository). Other formats answer `405`: use the format's client. A remote's cache takes no deploys. A deploy
  through a virtual repository whose default deployment repository the caller cannot read is refused naming only the
  virtual repository (`403` "permission denied: deploy on <key>", `401` to an anonymous caller), so the name of the
  hidden repository never shows; the deploy JSON names the default deployment repository the file went to.
  - Checksums sent as `X-Checksum-Sha256`, `X-Checksum-Sha1`, `X-Checksum-Md5` or `X-Checksum` (its algorithm told by
    its length, as the JFrog CLI sends the SHA-256) are compared with the content; a mismatch discards the upload and
    answers `400`.
  - The answer is `201` with Artifactory's deploy JSON: `repo`, `path`, `created`, `createdBy`, `downloadUri`,
    `mimeType`, `size` (a string), `checksums`, `originalChecksums` (the same values: content is verified, never
    taken from the client) and `uri`. A Maven checksum file a client uploads after its jar is checked against the
    stored jar and answered with `repo`, `path`, `created`, `createdBy`, `downloadUri` and `uri` only.
  - `X-Explode-Archive` answers `400`.
- **Checksum deploy** (`X-Checksum-Deploy: true`, no body) needs the SHA-256 (`X-Checksum-Sha256`, or a
  64-character `X-Checksum`), and a file with that content that the caller can read, in any repository. Then the
  stored content is deployed as if it had been uploaded, through the same checks. Otherwise the answer is `404`, the
  same whether the content is not stored at all or only in files the caller cannot read. The search reads only the
  repositories the caller can read, in one query, so copies elsewhere change neither the answer nor how long it
  takes; it looks at the first 1,000 files with that content there, and in a repository the caller can read only
  under some paths, files outside them count towards the 1,000 too. A request with only a SHA-1
  or MD5 is always `404`, because those collisions can be made on purpose. Clients then send the content: the JFrog
  CLI does for any answer but `2xx`, and tries a checksum deploy only for files of 10 KiB or more.
- **Matrix properties.** `PUT .../file.jar;build.name=app;team=infra` sets the file's properties with the file, in
  the same transaction: a deploy that is refused stores neither. They replace the file's properties, also when the
  same file is deployed again; a deploy without them keeps the properties a file has (new content clears them, as
  everywhere). Keys and values are percent-decoded as the JFrog CLI encodes them: a literal `;` in a path is `%3B`,
  a literal `,` in a value is `%2C`, and an encoded `/` (`%2F`) in a path segment is refused. Matrix parameters must
  come at the end of the path. Multi-valued properties (`key=a,b`, or a key twice) answer `400`: they come later.
  Other methods answer `400` when given matrix parameters (see the warning below about `+`).

- **Delete** (`DELETE`), from `generic` and `maven` local repositories. A file is deleted as on its native path:
  legal holds and releases still protect it. A folder deletes every file under it that the caller can read; the
  caller needs delete on each, checked before any is deleted. A folder with more than
  `artifactory.folderDelete.maxFiles` (10,000) files is left whole, with `409`: delete a deeper path. The bound counts
  every file under the folder, also those the caller cannot read, so that a folder of mostly hidden files costs no
  more to refuse than any other; the `409` tells a caller who can read part of the folder only that it holds more
  files than the bound. A folder
  delete is not one transaction: a file held by a legal hold stops it with `409`, after the files before it were
  deleted. A whole repository (`DELETE /artifactory/<key>/`) is not deleted here (`400`).

!!! warning "A `+` in a matrix parameter is a space"
    In a matrix parameter's key or value, `+` decodes as a space, as the JFrog CLI encodes a space:
    `;version=1.0+build5` stores `1.0 build5`. Send `%2B` for a literal plus (`;version=1.0%2Bbuild5`). Scripts that
    build deploy URLs by hand must encode it.

With the JFrog CLI:

```sh
jf rt upload "build/*.tar.gz" files-local/app/1.0/ --target-props "build.name=app;build.number=42"
# Downloads and deletes: jf rt download and jf rt delete search with AQL first, which is planned; meanwhile
jf rt curl -XGET /files-local/app/1.0/app-1.0.tar.gz -o app-1.0.tar.gz
jf rt curl -XDELETE /files-local/app/1.0/
```

`jf rt upload` sends a checksum deploy first for files of 10 KiB or more, then the content when that fails;
`--target-props` (and the CI's `vcs.*` properties `jf` adds by itself) become matrix properties; a property with several values is refused. `jf rt download` and `jf rt delete` cannot be used yet: they always search
with `api/search/aql` first, whatever the flags. `jf rt curl` passes the request on to `curl` with the server's URL
and credentials, so it works for single files and folders.

### Planned

In the order they ship ([ADR 0020, Rollout](adr/0020-artifactory-api.md#rollout)):

1. The storage API: file and folder info, `?list`, and properties.
2. AQL (`jf rt download`, `jf rt search`, `jf rt delete`, `jf rt set-props`).
3. Artifact, GAVC, property and checksum searches.
4. The `setup-jfrog-cli` workflow and Gradle and Maven plugin tests in CI.
5. Then build-info publishing, `api/security/token`, multi-valued properties, copy and move, and OIDC sign-in.

Every other path under `/artifactory/api/` answers `404` with `{"errors":[{"status":404,"message":"not found: no
such resource"}]}` today.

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
| Downloads of formats other than `generic` and `maven` | Fetched from a remote's upstream | Cache-only: fetch through `/<format>/<repo>/` first |
| Deploy and delete | Any repository type | `generic` and `maven` only; other formats use their clients |
| Checksum deploy | By SHA-1, SHA-256 or MD5 | By SHA-256 only, and only of content the caller can read; it is a server-side copy through the deploy checks, not a link |
| Matrix properties | Several values per key; also filters on `GET` | One value per key, on `PUT` only |
| Folder delete | Any size; deletes the folder too | At most `artifactory.folderDelete.maxFiles` files; folders are only paths, so nothing else remains |
| `jf rt download`, `jf rt delete` | Yes | Not yet (they need AQL): use `jf rt curl` or `curl` |
| Prefix | `/artifactory` | `/artifactory`, fixed |
| Cookies | Web UI sessions | Ignored under `/artifactory/`, which closes off cross-site requests |

JFrog and Artifactory are trademarks of JFrog Ltd. They are used here only to identify those products; Stashyard is
not affiliated with or endorsed by JFrog.
