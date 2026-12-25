---
title: "0020. An Artifactory-compatible API subset under /artifactory"
description: "ADR 0020: the plan for an Artifactory-compatible REST API subset in Stashyard under /artifactory, so the JFrog CLI and scripts work; rolled out in steps."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# 0020. An Artifactory-compatible API subset under /artifactory

- Status: accepted
- Date: 2026-12-14

## Context

Requirements §9 and §15 list "an Artifactory-compatible API subset" as a later goal, after phase 1; issue #43 asks
for "the commonly used parts of JFrog Artifactory's REST API, so existing scripts, the JFrog CLI and CI plugins work
against Stashyard": repository list and config, artifact deploy, download and info, storage and file list, search by
name and checksum, and API keys, with every supported endpoint documented. This record sets the scope and the rollout;
the answers to the questions raised while it was proposed are under Decisions at the end.

What Stashyard already has, and where it differs from Artifactory:

- **Repositories.** Kinds are `local`, `remote` and `virtual` (`repositories.kind`, migration 0001), as in Artifactory.
  Names match `^[a-z0-9][a-z0-9._-]{0,63}$` (`internal/repo`). Each format is served under `/<format>/<repo>/...`
  (`format.Mount`), and each format chooses its own stored paths. Some folders are internal to a format and hidden
  (`format.Hidden`).
- **Credentials** (ADR 0011, `internal/auth`). API keys are `sy_...` secrets (`iam.TokenPrefix`). They are sent as
  `Authorization: Bearer`, as a bare `Authorization` value, or as the password of HTTP Basic. A key can be scoped to
  repository names or patterns and to read-only (`tokens.repositories`, `tokens.read_only`). It can never do more
  than its owner. `syr_` keys are **replication** keys, accepted only at `/api/replication/v1`, and `syscim_` tokens
  are accepted only at `/scim/v2`. Neither is a user credential here. Local and LDAP passwords work over Basic, with
  lockout. Permission actions are `read`, `annotate`, `deploy`, `delete`, `manage` and `scan-exception`. Anonymous
  read is set per repository. Today a repository the caller may not read answers `401` (anonymous) or `403`, while a
  repository that does not exist answers `404`.
- **Content.** Blobs are addressed by sha256 only (`blobs.digest`, ADR 0005). Downloads send `ETag`, `Accept-Ranges`
  and `X-Checksum-Sha256` (`format.StreamArtifact`). Maven keeps sha1 and md5 in the artifact's metadata. No other
  format stores them, and the Conan handler answers `X-Checksum-Deploy` with `404` because "the server keeps no SHA-1
  index".
- **Properties** exist (migration 0013, `internal/artifact/properties.go`, docs/properties.md). They are one value
  per key, at most 64 per artifact. Keys are `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`. Values are at most 1024 bytes.
  Setting them needs `annotate`. They are dropped when the content changes. Artifactory properties can hold several
  values per key.
- **Search.** `GET /api/v1/search` matches a path or purl substring (with trigram indexes from 0005) and properties.
  The SQL uses parameters, and paths that a path-limited grant hides are filtered inside the store, so a page tells
  the caller nothing about them. **Builds** are recorded and promoted per ADR 0017, keyed by sha256.
- **Errors** are `{"error": "..."}`. The message comes from `httpx.Message`, which withholds internal details.
- **Limits.** Request bodies are capped per handler. There is no inbound request rate limiting: `internal/remote`
  handles only upstream rate limits. There is no PostgreSQL `statement_timeout`.
- **`server.publicURL`** is optional today.

### Clients, ranked by how many users would switch because of them

For each client, the source was read to find the endpoints it really calls. The ranking weighs how many pipelines
use the client against whether a native Stashyard client path already exists.

1. **JFrog CLI** (`jf rt ...`, [jfrog-cli](https://github.com/jfrog/jfrog-cli),
   [jfrog-client-go](https://github.com/jfrog/jfrog-client-go), both Apache-2.0). It is the most widely used client,
   and the other JFrog integrations below run it. Read from the source at `jfrog-client-go` 2792321:
   - `jf rt ping`: `GET api/system/ping`, which expects `200`.
   - `jf rt upload`: a `PUT` to `<repo>/<path>;k=v;...`. Properties travel as matrix parameters (`;` between keys,
     `,` between values, `\,` to escape). The upload sends `X-Checksum-Sha1`, `X-Checksum-Md5`, and the sha256 in
     **`X-Checksum`**, not `X-Checksum-Sha256` (`AddChecksumHeaders`). For files of at least 10 KiB it first tries a
     **checksum deploy**: the same `PUT` with no body and `X-Checksum-Deploy: true`. Any non-2xx answer makes it send
     the content (`uploadFileFromReader`). The response body must be JSON or empty, because `checksums.sha256` is
     read from it (`ExtractSha256FromResponseBody`). Multipart upload is attempted only if `api/system/version` is at
     least 7.82.2 and `GET api/v1/uploads/config` answers `{"supported": true}`.
   - `jf rt download`, `search`, `delete`, `set-props` and `delete-props` all start with **`POST api/search/aql`**.
     The query is built in `aqlquerybuilder.go` and uses `$and`, `$or`, `$eq`, `$ne`, `$match` and `$nmatch` over
     `repo`, `path`, `name`, `type` and `@<property>`. It includes `name`, `repo`, `path`, `actual_md5`, `actual_sha1`,
     `sha256`, `size`, `type`, `modified`, `created` and `property`, plus `.sort`, `.offset`, `.limit` and
     `.transitive()` when flags ask for them.
     - Download then issues a `GET` per file (a `HEAD` for `Accept-Ranges` when splitting). It verifies the sha1
       from AQL when one is present, and skips the check when it is empty. It skips a local file only when both
       `actual_md5` and `actual_sha1` match it (`IsEqualToLocalFile`).
     - Delete issues `DELETE` per file, or per top folder with `type: any`.
     - Props issue `PUT` or `DELETE api/storage/<repo>/<path>?properties=...&recursive=0|1`. Symlink downloads read
       `GET api/storage/...?properties=` and treat `404` as "none".
   - Configuring a server with a user and password, without `--basic-auth-only`, makes the next command
     `POST api/security/token` for a refreshable token. A failure there fails the command (`tokenrefresh.go`,
     `cliutils/utils.go`). An access token that is not a JWT only logs a warning.
   - The CLI also calls `POST api/system/usage` unless `JFROG_CLI_REPORT_USAGE=false`.
2. **curl and scripts against `/artifactory/...`.** These are the long tail: deploy, download, `api/storage`
   info and listings, quick searches, and `api/repositories`. The endpoints are simple, so supporting them unchanged
   is cheap, and scripts are what blocks most migrations.
3. **GitHub Actions `setup-jfrog-cli`** ([source](https://github.com/jfrog/setup-jfrog-cli), Apache-2.0, read at
   6675b0c). It installs the CLI, from `releases.jfrog.io` or through an Artifactory remote (`download-repository`,
   a plain `GET` of `<repo>/v2-jf/<version>/jfrog-cli-<arch>/jf`). It configures the CLI from `JF_URL` and
   `JF_ACCESS_TOKEN`, or from `JF_USER` and `JF_PASSWORD`. Its post step runs `jf rt ping`, and runs
   `jf rt build-publish` when build info was collected (`disable-auto-build-publish`). OIDC goes to
   `POST /access/api/v1/oidc/token`, outside `/artifactory`. Evidence and job-summary calls fail soft.
4. **Gradle and Maven Artifactory plugins** (the Java [build-info](https://github.com/jfrog/build-info) extractor,
   Apache-2.0, read at e4f1aac). They read `api/system/version` and `PUT` each file with `X-Checksum-Sha1` and
   `X-Checksum-Md5`. Checksum deploy uses those two only, with no sha256 (`Upload.java`). Build info goes to
   `PUT api/build`. They rank lower because plain `mvn deploy` and `gradle publish` already work against
   `/maven/<repo>/`. Switching means a small build-file change, not a lost feature, apart from build info.
5. **Jenkins Artifactory plugin.** This uses the same Java client, plus `api/repositories?type=` for its forms.
   JFrog marks it [legacy](https://docs.jfrog.com/integrations/docs/legacy-plugins), replaced by the Jenkins
   [JFrog plugin](https://docs.jfrog.com/integrations/docs/jenkins-jfrog-plugin), which runs the JFrog CLI (rank 1).
6. **Terraform `artifactory` state backend.** This stores state as a plain file at `<url>/<repo>/<subpath>`, with no
   locking ([v1.2 docs](https://developer.hashicorp.com/terraform/language/v1.2.x/settings/backends/artifactory)).
   It was deprecated in Terraform v1.2.3 and **removed in v1.3**
   ([upgrade guide](https://developer.hashicorp.com/terraform/language/v1.3.x/upgrade-guides)). OpenTofu, forked
   after the removal, does not have it. Only installs pinned to Terraform 1.2 or earlier use it. v1 serves it anyway,
   because it is only `GET`, `PUT` and `DELETE` of one file, but it gets no work of its own.

Artifactory's own documentation, used for the response shapes:

- [Deploy Artifact by Checksum](https://docs.jfrog.com/artifactory/reference/deployartifactbychecksum.md):
  `X-Checksum-Deploy`, `X-Checksum-Sha1`, `X-Checksum-Sha256`, and `X-Checksum` resolved by length. An unknown
  checksum answers `404`. The checksum must match a **user-readable** artifact.
- [Get Storage Item Information](https://docs.jfrog.com/artifactory/reference/getstorageitem.md): file and folder
  info, `list`, `deep`, `depth`, `listFolders`, `mdTimestamps`, `includeRootPath`, and `properties`. Its error schema
  is `{"errors":[{"status","message"}]}`.
- [Set](https://docs.jfrog.com/artifactory/reference/setitemproperties.md) and
  [delete](https://docs.jfrog.com/artifactory/reference/deleteitemproperties.md) item properties.
- [AQL](https://docs.jfrog.com/artifactory/reference/searchaql.md), with its
  [criteria](https://docs.jfrog.com/artifactory/docs/aql-search-criteria),
  [output](https://docs.jfrog.com/artifactory/docs/aql-query-output) and
  [overview](https://docs.jfrog.com/artifactory/docs/artifactory-query-language). The body is text, limited by
  default to 6,000 characters (longer answers `400`). The `range` has `start_pos`, `end_pos`, `total` and a
  `notification` when trimmed. Anonymous requests are rejected. Non-admins may query `items` only, and results must
  include `repo`, `path` and `name`. Results are limited to readable repositories.
- [Artifact](https://docs.jfrog.com/artifactory/reference/searchartifact.md),
  [GAVC](https://docs.jfrog.com/artifactory/reference/searchgavc.md),
  [property](https://docs.jfrog.com/artifactory/reference/searchproperty.md) and
  [checksum](https://docs.jfrog.com/artifactory/reference/searchchecksum.md) search: `{"results":[{"uri"}]}`, with
  `X-Result-Detail: info, properties`, and repositories given as "local, remote-cache or virtual".
- [Get repositories](https://docs.jfrog.com/artifactory/reference/getrepositoriesbytypeandproject.md) (`key`, `type`,
  `description`, `url`, `packageType`) and
  [repository configuration](https://docs.jfrog.com/artifactory/reference/getrepositoryconfiguration.md).
- [System health ping](https://jfrog.com/help/r/jfrog-rest-apis/system-health-ping): `200` with `OK`. The JSON of
  `api/system/version` (`version`, `revision`) is taken from `jfrog-client-go` (`system.go`), not the docs.

Two discrepancies to settle in contract tests: the checksum-deploy page shows the path as `.../{filePath}/checksum`,
while every client `PUT`s to the file path itself. Clients are the authority. The docs do not say how the property
search combines several keys.

## Decision

### Endpoint tiers

**v1, which must work unchanged for the JFrog CLI, curl scripts and `setup-jfrog-cli`:**

| Endpoint | Behaviour in Stashyard |
| --- | --- |
| `GET`/`HEAD /artifactory/<repo>/<path>` | Delegates in-process to the repository's format handler for `generic` and `maven`, whose client paths are their stored paths. For other formats, serves stored files from local repositories and remote caches through `format.ServeArtifact`, with the vulnerability gate and **cache only, no upstream fetch**: a file not yet cached answers `404` with "not cached; fetch it through /<format>/<repo>/ first", and docs/artifactory.md says so. Adds `X-Checksum-Sha1`, `X-Checksum-Md5` and `X-Checksum-Sha256`, plus Range support as today. |
| `PUT /artifactory/<repo>/<path>[;k=v...]` | `generic` and `maven` only, through their handlers, so version policy, overwrite rules, quotas, Maven metadata, hooks and audit all apply. Other formats answer `405`, saying "use the format's client". Supplied `X-Checksum-Sha1`, `-Md5`, `-Sha256` and `X-Checksum` are verified after ingest; a mismatch discards the upload and answers `400`. Matrix properties are validated before ingest and committed in the same transaction as the artifact. A value list (`,`) answers `400`; a key given twice keeps its last value, since `jf rt upload --build-name` in GitHub Actions repeats `vcs.revision` and `vcs.url` (the last `vcs.url` with `.git`). The answer is `201` with the deploy JSON (`repo`, `path`, `created`, `createdBy`, `downloadUri`, `mimeType`, `size` as a string, `checksums`, `originalChecksums`, `uri`). `X-Explode-Archive` answers `400`. |
| Checksum deploy (`X-Checksum-Deploy: true`) | Links an existing blob, with no body. It needs a **sha256** (`X-Checksum-Sha256`, or a 64-character `X-Checksum`). The blob must back an artifact the caller can **read**, in any repository. Otherwise the answer is `404`, the same whether the blob is missing or unreadable, and every client falls back to sending the content. Requests with only sha1 or md5 always get `404` (see Security). Implemented (step 3) as a server-side copy of the stored content through the format's handler, so every deploy check applies; the content is still stored once. |
| `DELETE /artifactory/<repo>/<path>` | A file: `artifact.Store.Delete`, which honours legal holds and release and build pins. A folder: deletes the files under it, needing `delete` on each, up to `folderDelete.maxFiles` (10,000). Above that, nothing is deleted and the answer is `409`, saying to delete a deeper path. |
| `GET /artifactory/api/storage/<repo>/<path>` | File info and folder info. A folder exists only as a prefix of readable files: its `created` and `lastModified` come from the oldest and newest file under it, and `children` comes from `artifact.Store.Tree`. Remote caches answer as `<remote>-cache`. |
| `...?list[&deep=1&depth=N&listFolders=1&mdTimestamps=1&includeRootPath=1]` | Lists readable files only, with `sha1` once known. The answer is counted before it is written: above `listing.maxEntries` (100,000) it is `400`, saying to narrow the path. |
| `GET ...?properties[=k1,k2]` | Each value as a one-element array, as Artifactory's multi-value shape needs. `404` when none of the requested keys is present, which the CLI reads as "none". |
| `PUT ...?properties=k=v;k2=v2[&recursive=0\|1]` and `DELETE ...?properties=k1,k2` | Needs `annotate` on each path. Both `;` and `\|` are accepted as separators. A value list with more than one value, or a key given twice, answers `400` in v1 (unlike deploy's matrix parameters, where the last value of a repeated key is kept), saying that multi-valued properties are not supported yet (Decisions 2). `recursive=1` on a folder applies to the readable files under it, bounded like folder delete. `recursive=0` on a folder answers `400`: there are no folder properties. |
| `POST /artifactory/api/search/aql` | The bounded subset described under AQL below. |
| `GET /artifactory/api/search/artifact?name=&repos=` | A name substring, or `*` and `?` wildcards, over local repositories and remote caches. |
| `GET /artifactory/api/search/gavc?g=&a=&v=&c=&repos=` | Maven repositories, from the purl and the Maven layout. Needs at least one of `g`, `a`, `v` and `c`. `specific` answers `400` in v1. |
| `GET /artifactory/api/search/prop?k=v1,v2&k2=&repos=` | A key with no value matches any value. Keys combine with AND; a comma list within one key is OR. Documented as not verified against a live Artifactory (Decisions 5). |
| `GET /artifactory/api/search/checksum?sha256=\|sha1=\|md5=&repos=` | Exactly one checksum. sha1 and md5 use the indexes PR 6 adds. |
| `X-Result-Detail: info, properties` on the four searches | Adds the file info and the properties of each result. |
| `GET /artifactory/api/system/ping` | `200 OK`, `text/plain`. Anonymous is allowed (it reveals nothing). |
| `GET /artifactory/api/system/version` | `{"version": <compat version>, "revision": "stashyard-<version>", "addons": [], "license": ""}`. The compat version is `artifactory.version`, default `7.90.0` (Decisions 1). |
| `GET /artifactory/api/v1/uploads/config` | `{"supported": false}`, so multipart upload is never attempted. |
| `GET /artifactory/api/repositories[?type=&packageType=]` | Readable repositories as `key`, `type` (`LOCAL`, `REMOTE` or `VIRTUAL`), `description`, `url` (the repository's own address under the prefix, as JFrog documents it; a remote's upstream is in the single-repository answer) and `packageType`. Supports `limit` and `offset`. |
| `GET /artifactory/api/repositories/<key>` | Needs read. A minimal configuration: `key`, `rclass`, `packageType`, `description`, `url` (remote; omitted when it points at a repository of this server the caller cannot read), `repositories` and `defaultDeploymentRepo` (virtual; only the members the caller can read). Never includes credentials or secrets. |

**Later, in the order of the PR list below, once v1 has shipped:**

- `PUT /api/build` (build-info publish), mapped onto ADR 0017 builds. **Shipped**: it records a closed build through
  `POST /api/v1/builds`, with artifacts pinned at the sha256 of the CLI's upload responses (docs/artifactory.md,
  "Build info"). It came first: it is the most common call after upload, and the model already existed.
- `POST /api/security/token`, minting a short-lived `sy_` key, scoped like the caller asks and never wider than its
  owner, for `jf c add` with a password. **Shipped**: the key is created through the native `POST /api/v1/tokens`,
  so every key rule applies (the caller's own key; read-only and repository-limited like the key used; no later than
  that key's expiry and within the owner's maximum lifetime; none from a CI key; audited as `token.create`), and it
  always expires, an hour by default. Only scopes meaning the caller's own permissions are accepted; another user,
  `audience`, refresh and non-expiring tokens answer `400` or `403`; `refreshable=true` is accepted and ignored, and
  the answer's scope is always `member-of-groups:*`. The answer has no `refresh_token`: the CLI
  refreshes only tokens it can read as JWTs, so it keeps the key until it expires (docs/artifactory.md).
  `api/security/encryptedPassword` answers `409`, which the CLI reports as "not configured to encrypt passwords",
  so `--enc-password=false` is still needed.
- Multi-valued properties, with their own design note on the `/api/v1` shape and a migration of
  `artifact_properties`: `build.name`/`build.number`-style properties and AQL `@prop` matching rely on them, so they
  come before copy and move.
- `POST /api/copy` and `POST /api/move` for `generic`, reusing promotion's blob-linking copy (ADR 0017).
  **Shipped**, for `generic` and `maven`, ahead of multi-valued properties: the CLI copies and moves file by file,
  and properties are copied as they are, so nothing in them waits on multi-valued properties. Rather than
  promotion's link, a copy is a deploy of the stored content through the target's format handler, as checksum
  deploy is, so permissions, version policy, overwrite rules, quotas, hooks and audit all apply (the content is
  still stored once); a move then deletes the source through its handler, which keeps holds and pins. Every file
  is checked for `deploy` on the target (and `delete` on the source for a move) before anything is written; the
  other deploy checks are made file by file, so a copy of several files is not all-or-nothing. A file the
  vulnerability gate blocks in its repository is neither copied nor moved, and a checksum deploy does not link
  content the gate blocks. A folder is bounded by `folderDelete.maxFiles`. `dry` and `failFast` are honoured; `suppressLayouts` changes
  nothing, as there are no layouts.
- `POST /access/api/v1/oidc/token`, mapped onto the existing keyless CI exchange (`sso.CIExchange`), for
  `setup-jfrog-cli` OIDC.
- AQL `.transitive()`, `type: folder` results, and the `builds` domain behind `--build`.

**Never, with reasons:**

- Replication, federation, permission targets, users, groups and the security APIs (`api/v2/security/*`,
  `api/security/*` except the token above). These models differ (ADR 0011 and 0018), so a mapping would grant the
  wrong thing. Use `/api/v1`, the CLI and config as code.
- Repository create, update and delete. Use config as code or `/api/v1`.
- JFrog API keys (`AKCp...`) and JFrog access tokens (JWTs) as credentials. They cannot be verified here.
- Per-format Artifactory prefixes (`api/npm`, `api/docker`, `api/pypi`, `api/go`, `api/nuget`). Native clients point
  at `/<format>/<repo>/` instead.
- Archive explode (`X-Explode-Archive`). It is a zip-slip and resource-exhaustion surface for little use.
- Multipart upload (`api/v1/uploads`). A single `PUT` streams already.
- User plugins (`api/plugins`), Xray, Distribution, release bundles, Evidence, `api/system/usage` (it answers `404`;
  the CI job checks that this does not fail commands), and `api/storageinfo`.

### AQL subset

- **Grammar.** `items.find(<criteria>)`, optionally followed by `.include(<fields>)`, `.sort({"$asc"|"$desc":
  [<fields>]})`, `.offset(n)` and `.limit(n)`, each at most once, in any order. Criteria are a JSON object.
  Comma-separated keys mean AND. Operators are `$and` and `$or` (arrays), and `$eq`, `$ne`, `$match`, `$nmatch`,
  `$gt`, `$gte`, `$lt` and `$lte`. A short form `"field": "value"` means `$eq`.
- **Fields.** `repo`, `path`, `name`, `type` (`file` or `any`; `folder` matches nothing in v1), `size`, `created`,
  `modified`, `updated`, `created_by`, `modified_by`, `sha256`, `actual_sha1` and `actual_md5`, plus `original_*`,
  which are equal to them. Property criteria are `"@key"` with the same operators. `$match` takes `*` and `?`.
  `property` and `property.*` may be included.
- **Path semantics.** As in Artifactory, `path` is the folder (`.` at the root) and `name` is the file name. The
  compiler joins them into one pattern on the stored path whenever it can, so the `(repository_id, path)` index and
  the 0005 trigram index serve the query.
- **Refused with `400`:** other domains (`builds`, `archive.entry`, `artifact.module.*` and `release_artifact`),
  `$msp`, `$before` and `$last`, key patterns other than `@*`, `.transitive()` and `.distinct()`.
- **Output.** `repo`, `path` and `name` are always included. Remote caches are named `<remote>-cache`, and both forms
  are accepted in criteria. A virtual repository named in `repo` (`$eq` or
  `$match`) stands for its readable members, and results name each member's key. With `property` included, `.sort`
  still applies, because results are not joined rows.
- **Anonymous AQL answers `401`**, as Artifactory does.
- **Settled in rollout step 5**, from the queries `aqlquerybuilder.go` emits: the members of an object inside `$or`
  are alternatives (one must hold), as in Artifactory; the CLI relies on it for `--exclusions` and wraps each
  repository, path and name triple of an `$or` in an `$and`. `"@*"` is accepted after all, as "any key": the CLI
  sends `{"@*":{"$match":"*"}}` to fetch properties after a sorted or limited search. Other key patterns stay
  refused. A property `$ne` or `$nmatch` holds when the item has no such value, which is what `--exclude-props`
  means.

### Authentication mapping (only under the prefix)

| Client sends | Stashyard treats it as |
| --- | --- |
| `Authorization: Bearer sy_...` | An API key (unchanged). |
| `X-JFrog-Art-Api: sy_...` | An API key. Only `sy_` secrets are accepted in this header, never passwords. It is ignored if `Authorization` is present. |
| Basic `user:sy_...` | An API key as the password (unchanged; the username is not checked against the key's owner). |
| Basic `user:password` | A local or LDAP password, with lockout (unchanged). Each request hashes a password, so the docs steer users to keys. |
| `syr_...` and `syscim_...` | `401`, as everywhere outside their own APIs. |
| JFrog `AKCp...` keys and JWT tokens | `401` ("create a Stashyard API key"). |
| A portal session cookie | Ignored. No client uses cookies here, and that closes off cross-site requests. |

Key scopes apply unchanged. A read-only key gets `403` on `PUT`, `DELETE` and property changes. A key limited to
some repositories sees the others as if they did not exist.

**Hidden repositories answer like missing ones.** Under the prefix, a repository or path the caller may not read is
indistinguishable from one that does not exist. Anonymous callers get `401` with `WWW-Authenticate` for both, so
clients send credentials. Authenticated callers get `404` for both. `403` is used only when the caller can read the
target but lacks the action (deploy, delete or annotate), because then existence is already known. This differs
from `/api/v1`, on purpose: Artifactory clients probe paths blindly.

### Error format

Under the prefix only, every error is `{"errors":[{"status":<int>,"message":"..."}]}`, with the same status codes and
the same `httpx.Message` text as elsewhere, so nothing more leaks. A small writer wraps `httpx.Error`, and format
handlers called through delegation get it through the response writer. `/api/v1` and native format paths keep
`{"error": "..."}`. `429` and `503` keep `Retry-After`.

### Repository name mapping

- A key is our repository name, matched exactly. Keys that break our name rule (upper case, for example) answer like
  a missing repository, unless `artifactory.aliases` maps them.
- `artifactory.aliases` maps an Artifactory key to a Stashyard repository name (exact match, both ways). An alias
  goes through the same hidden-equals-missing rule as the name it maps to, and results name the key the client used
  in its request where one was given. Startup validation fails if an alias equals a real repository name or a
  `<remote>-cache` form, naming the conflict. A target that does not exist is logged as a warning, not refused (a
  deleted target would otherwise stop every node at its next start), and the alias answers like a missing
  repository. Aliases arrive in rollout PR 2.
- `local`, `remote` and `virtual` map one to one (rclass and `type`). A remote's cached content is addressed as
  `<remote>-cache`: in storage URLs, in AQL and search results, and in `repos=`. `<name>-cache` resolves to the remote
  `<name>` only if no repository is really called `<name>-cache`. Creating a repository `<x>-cache` while a remote
  `<x>` exists is refused (`400`) while the gate is on, and enabling the gate fails at startup if such a pair
  exists, naming it.
- Package types, from the list in `jfrog-client-go`: `apt` is `debian`, `apk` is `alpine`, `rubygems` is `gems` and
  `goproxy` is `go`. `generic`, `maven`, `npm`, `docker`, `pypi`, `nuget`, `helm`, `cargo`, `conan`, `conda`, `cran`,
  `composer`, `cocoapods`, `swift`, `terraform`, `vagrant` and `gitlfs` keep their names. `maven` repositories also
  match `packageType=gradle`. `ansible`, `huggingface` and `pub` have no type in that list and report their own
  names.

### Security

- **AQL is parsed, never pasted.** A hand-written parser turns the text into a typed AST. It uses a bounded
  tokenizer and `encoding/json` for the criteria, with `UseNumber`, and refuses duplicate keys and unknown fields or
  operators. A compiler turns the AST into SQL from fixed fragments: every value is a `$n` parameter, and `LIKE`
  patterns are escaped as `artifact.Store.Search` does. Column names come from an allowlist map. They are never copied
  from input. A Go fuzz test (`FuzzAQL`) asserts that parsing never panics and that the limits always hold. It also
  asserts that the SQL text depends only on the shape of the AST: compiling the query again with every literal
  replaced gives the same SQL, with only the parameters changed.
- **Cost limits.** The query is at most `aql.maxQueryLength` (6,000 bytes, as Artifactory's default), with
  nesting depth 8, 64 criteria and 16 property criteria. `.limit` is at most `aql.maxResults` (10,000), which is also
  the default. `offset + limit` is at most 100,000. A trimmed result gets Artifactory's `notification`. Every AQL and
  search query runs in a read-only transaction with `SET LOCAL statement_timeout` (`aql.timeout`, 10 s); a timeout
  answers `400` ("query too expensive").
- **Hidden and missing take the same time.** Each node holds the set of all repository names in memory, read in one
  query together with every definition (which fills the definition cache), and read again after every change (the
  repository notification, a reconnect, or 30 s). A name that is not a valid name is missing at once. A valid name
  outside the set costs one indexed lookup of that name (`SELECT EXISTS ... WHERE name = $1`): another node may have
  created it since the set was read, before its notification arrived, and the client that created it must find it on
  every node. Nothing is kept for a name that does not exist, so probing names costs no memory. A name in the set is
  answered from the cache; when the API hides such a repository from the caller, it makes the same lookup of its name,
  so a hidden and a missing repository both cost exactly one lookup (measured medians: 126 µs each for a hidden and a
  missing name; without the API's lookup the hidden one answered 15 µs sooner). The count depends only on the key: a
  `<name>-cache` key that names nothing looks up both names, so every such key answered as missing costs two lookups,
  whether `<name>` is missing, a local or virtual repository (readable or not) or a remote hidden from the caller, and
  for an alias ending in `-cache` or a repository really called `<name>-cache` (medians: 137 µs for `secret-cache` and
  136 µs for `nosuch-cache`; with one lookup fewer for an existing `<name>`, `secret-cache` answered 13 µs sooner,
  telling that `secret` exists). A lookup shares a read of the set only if that read has not started its query yet, so
  it never uses a set read before it came. Reading the set again after a change, the node keeps it only if no further
  change was announced meanwhile. If the set cannot be read, lookups go to the database for each name, and the node
  tries the set again after a 1 s backoff, not on every lookup; only then can a hidden repository answer one round
  trip slower than a missing one.
- **No leak through results, counts or errors.** The readable repository set (key scope, grants and anonymous read)
  is resolved first, and SQL only ever sees `repository_id = ANY($readable)`. A repository the caller cannot read is
  never read, timed or counted. Path-limited grants and `format.Hidden` folders are filtered inside the store loop,
  as `ListProperties` does, so pages fill only with visible rows. `range.total` and listing sizes count visible rows
  only. Folder info for a prefix with no readable file is `404`. Naming an unreadable repository in `repos=` or in
  AQL gives the same empty `200` as naming one that does not exist. The same rules apply to the four searches,
  `?list` and `api/repositories`.
- **Checksum deploy is not an oracle.** It links only blobs that back an artifact the caller can read, and it answers
  the same `404` otherwise. It needs sha256. SHA-1 and MD5 collisions can be made on purpose, so linking by them would
  let someone who planted a colliding file have a victim's deploy record the planted content. Java clients send only
  sha1 and md5, so they always upload the content. That costs bandwidth, never correctness.
- **Rate limiting.** A per-node token bucket per principal (key, user, or client IP for anonymous) covers
  `/artifactory/api/search/*` (`search.rate`, 50/s, burst 100, so a JFrog CLI spec of many patterns from one service
  account fits) and, opt-in, all requests under the prefix (`rate`, off by default: one CI service account makes all
  its downloads with one key, and the node-wide limits bound every API). Over the limit, the answer is `429` with `Retry-After`. Nodes are stateless, so the cluster-wide limit is
  that times the node count; the docs say so. Password lockout still covers Basic.
- **Bodies and paths.** The AQL body is read through `MaxBytesReader` at the query limit. A build info body
  (`PUT api/build`) is read at 16 MiB, the native build API's limit, and at most 10,000 artifacts and 10,000
  dependencies are taken, counted before any is looked up; its requests count against the search rate limit. A
  dependency that carries only a sha1 is mapped to the sha256 of a file the caller can read with that sha1 (one query,
  scoped to the repositories the caller can read, each looked up on its own index entries, checked by path, under one
  `aql.timeout`), so a publish learns no more than `api/search/checksum` would tell; other sha1s are left out. What
  remains: blob rows are global, so a sha1 some content has costs about one index probe per readable repository more
  than a sha1 no content has. The vcs and CI URLs are stored without credentials (and the CI URL without its query). Quick search query strings are
  at most 8 KiB, with AQL's caps (16 property comparisons) and patterns of at most 1,024 bytes and 16 wildcards. Uploads keep each repository's `maxUploadSize` and quota. Paths are taken from
  `URL.EscapedPath()` and decoded once. An unescaped `;` starts matrix parameters, and a literal `;` in a name must be
  `%3B`. An encoded `/` in a segment is refused. The decoded path must pass `artifact.ValidatePath` (no empty, `.` or
  `..` segment, control characters or backslash). The repository key must match the name rule before any lookup.
- **Audit.** Every write is audited as its `/api/v1` and format equivalents are, with the client marked
  `"api": "artifactory"`.

### Feature gate and configuration

The surface stays small for installs that do not need it, and the server has no cost when the gate is off. It is
**off by default** in v1: an opt-in for a new parser surface, not a paid tier (requirements §1, principle 1). It is
node configuration, not a run-time setting, because it changes routing. When it is off, nothing under the prefix is
routed: every path there answers the generic `404`, and the AQL parser cannot be reached. A test pins that from the
PR that adds the prefix. Enabling it is one line, shown commented out in the docs, the Helm values and the NAS
compose `.env.example`. "On by default" is revisited after the AQL fuzzing and the leak matrix have shipped in a
release.

```yaml
artifactory:
  enabled: false          # STASHYARD_ARTIFACTORY_ENABLED
  prefix: /artifactory    # not configurable in rollout PR 2: the prefix is fixed at /artifactory
  version: "7.90.0"       # reported by api/system/version; the CI job pins the CLI against it
  aliases: {}             # Artifactory key -> Stashyard repository name
  aql: {maxQueryLength: 6000, maxResults: 10000, timeout: 10s}
  rate: {perSecond: 200, burst: 400}
  search: {rate: {perSecond: 10, burst: 20}}
  listing: {maxEntries: 100000}
  folderDelete: {maxFiles: 10000}
```

Enabling the gate requires `server.publicURL`, because `uri` and `downloadUri` are absolute. Startup validation
fails with a message naming the missing setting.

### Migration 0021, needed for checksums only

Blobs know only their sha256. The CLI checks downloads against `actual_sha1` and skips unchanged files only when
`actual_md5` and `actual_sha1` both match. File info, `X-Checksum-*` headers and checksum search all expose sha1 and
md5. So `0021_blob_checksums` adds:

```sql
SET LOCAL lock_timeout = '10s';
ALTER TABLE blobs ADD COLUMN sha1 text, ADD COLUMN md5 text;
ALTER TABLE blobs ADD CONSTRAINT blobs_sha1_hex CHECK (sha1 ~ '^[0-9a-f]{40}$') NOT VALID,
                  ADD CONSTRAINT blobs_md5_hex  CHECK (md5  ~ '^[0-9a-f]{32}$') NOT VALID;
-- plus blob_checksum_state (the backfill's cursor and pending estimate, one row)
-- and blob_checksum_failures (blobs the backfill could not read, ON DELETE CASCADE from blobs)
```

- The columns are nullable with no default, so adding them changes only the catalog. The checks are `NOT VALID`:
  they hold for every row written from now on, and adding them does not scan the table (every existing row is
  `NULL` anyway). The ACCESS EXCLUSIVE lock waits at most 10 seconds, like migrations 0015 to 0020.
- 0021 adds **no index** on the new columns. The backfill walks the primary key in digest order, and the lookups by
  sha1 and md5 (checksum search, PR 6) bring their own indexes in that PR's migration, so they are not maintained
  before anything reads them.
- `blob.Ingest` computes both hashes on every upload, whether the gate is on or off, so turning the gate on later
  needs no new backfill.
- A `blob.checksums` job backfills older blobs, configured under `blob.checksums` (`enabled`, `bytesPerSecond`,
  `interval`, `budget`). It runs on one node at a time (an advisory lock, ADR 0006), reads each blob through the
  verifying reader at a token-bucket rate (opening a blob, even a missing one, counts 64 KiB), and stops after its
  budget. Its cursor is persisted in `blob_checksum_state`, so the next run continues after the last blob visited
  and wraps around at the end of the digest space; a run that went round without finding a blob left marks the
  backfill done (`done_at`), and runs then rest for 7 days before walking the primary key again (measured at
  about 0.5 s per million blobs), which picks up blobs written by nodes of the earlier release and failures due
  for a retry. A blob that is missing or unreadable (including content that fails its sha256) is recorded in
  `blob_checksum_failures` and skipped for 7 days, then retried, so failing blobs never stall progress. Until a blob
  is filled, its `actual_sha1` and `actual_md5` are empty and the headers are left out. The CLI then skips its
  check rather than failing. `stashyard_blob_checksums_pending`, `_filled_total` and `_failed_total` report it.
- The backfill reads the whole store once: with S3 or Azure, its request and egress costs, and about 38 days per
  100 TiB at the default 32 MiB/s. The upgrade notes and the configuration reference say so.
- Nodes still on the previous release during a rolling upgrade write `NULL`, which the job later fills.
- Replicas compute the hashes when they ingest.

Multi-valued properties are **not** in 0021. They would change the `artifact_properties` key and the semantics of
`/api/v1` properties, so v1 refuses multi-value writes with a clear `400`; they are the second later item.

### Test plan

- **The real JFrog CLI in CI.** A pinned release (the current `jf` 2.x when the PR lands) is downloaded over https
  from `releases.jfrog.io` into its own empty directory. Its sha256 is recorded in the repository and checked before
  the binary runs. The job runs with `JFROG_CLI_AVOID_NEW_VERSION_WARNING=true` against a compose stack with
  `registry.example.org`-style placeholder configuration. It checks:
  - `jf c add --access-token`;
  - `ping`;
  - `upload`, with properties, checksum deploy and a repeat upload;
  - `download`, with a skip of an identical file and a corrupt-sha1 negative;
  - `search`, with `--props`, `--exclusions`, `--sort-by` and `--limit`;
  - `set-props` and `delete-props`;
  - `delete`, of files and of folders;
  - a read-only key refused;
  - a hidden repository behaving as missing.
- **`setup-jfrog-cli`.** A workflow in this repository runs the action against a service-container Stashyard, and
  checks from the job's log that its post step published the build info.
- **Gradle and Maven plugins.** A smoke test in `test/live` runs `artifactoryPublish` with the Gradle plugin (from
  the Gradle Plugin Portal) and `mvn deploy` with the Maven plugin (from Maven Central), against `generic` and
  `maven` repositories. Exact plugin versions are pinned and their checksums verified.
- **Gate off.** From PR 2 on, a test asserts that with the gate off every path under the prefix answers the generic
  `404` and the AQL parser is never called.
- **Contract tests.** Golden JSON is built by hand from the shapes in JFrog's public docs cited above, with
  placeholder data only (`registry.example.org`, `example-org/example-repo`, `owner@example.com`). No captures from
  any real Artifactory server are used. The tests cover every v1 endpoint, the error shape and the status codes.
- **AQL.** The fuzz test runs in CI for a fixed time, with a seed corpus taken from the queries
  `aqlquerybuilder.go` emits. Table tests cover each operator, the limits and the timeout, using a query made slow on
  purpose.
- **Permission leaks.** A matrix test covers anonymous users, read-only keys, keys scoped to a repository, and grants
  limited to paths. It checks every v1 endpoint against a hidden repository, a hidden path and a hidden format folder.
  It asserts byte-identical answers for "missing" and "hidden", no hidden rows in pages, counts or `range.total`, and
  checksum deploy `404` for content found only in a hidden repository.
- **Mutation checks** on each permission filter: removing the filter must fail a test.

### Rollout

One PR at a time, in this order. Every PR keeps the gate off by default. `docs/artifactory.md` first appears in PR 2,
with the supported endpoints (kept exact), the cache-only rule for other formats, and a migration guide: moving a
JFrog CLI pipeline (URL, key, `jf c add`), `setup-jfrog-cli` settings, and a known-differences table. Each later PR
grows it.

1. Migration 0021: sha1 and md5 at ingest, the backfill job, and `sha1` and `md5` in `/api/v1` artifact details.
2. The `internal/artifactory` skeleton: config and gate (with the gate-off test), aliases, prefix routing, the error
   writer, the authentication adapter and the hidden-equals-missing rule, ping, version, `uploads/config`, and
   `api/repositories`. Contract tests. `docs/artifactory.md` with the migration guide. The CLI CI job starts with
   `ping`.
3. Deploy, download, `HEAD` and delete: checksum headers, checksum deploy, matrix properties, the deploy JSON, and
   bounded folder delete. CLI `upload`. The leak matrix starts here.
4. The storage API: info, `?list`, and properties `GET`, `PUT` and `DELETE`.
5. AQL: the parser, compiler, limits, timeout, rate limiter and fuzz test. CLI `download`, `search`, `delete` and
   props.
6. The quick searches (artifact, GAVC, prop and checksum, with a migration indexing sha1 and md5) and
   `X-Result-Detail`.
7. The `setup-jfrog-cli` workflow and the Gradle and Maven smoke tests. Then the later items, in the order listed
   under Endpoint tiers.

Status: steps 1 to 7 have shipped, and of the later items build info, then `api/security/token` with copy and
move. Next: multi-valued properties, OIDC sign-in, then the AQL additions.

## Consequences

- JFrog CLI pipelines, `setup-jfrog-cli` workflows and curl scripts move by changing the URL and the key. The JFrog
  plugins for Jenkins, Azure DevOps and others come with the CLI. Gradle and Maven plugin users deploy unchanged; the
  CLI and `setup-jfrog-cli` publish build info, which the plugins' build info is not yet tested against.
- A second error shape and a second visibility rule (hidden equals missing) exist, under one prefix. Both are
  isolated in one writer and one adapter, and the leak matrix pins them.
- Every upload now computes sha1 and md5 as well, which costs some CPU. A one-off backfill reads the store once.
- Folders remain prefixes, and properties remain single-valued. Where Artifactory differs, the answer is an explicit
  `400`, documented per endpoint, never a silent difference.
- AQL is a parser that must be maintained and fuzzed. Its subset is what the CLI emits, plus the documented fields.

## Decisions

Answers to the questions raised while this record was proposed, folded into the sections above:

1. **Compat version.** `artifactory.version`, default `7.90.0`. The CI job pins the JFrog CLI against it, and
   `uploads/config` answering `supported: false` is fine.
2. **Multi-valued properties.** Refused in v1 with a clear `400`. They are a later item ahead of copy and move,
   with their own design note on the `/api/v1` shape.
3. **Gate.** Off by default in v1, in node configuration rather than the run-time settings store, because it changes
   routing. Enabling it is one line in the docs, the Helm values and the NAS compose `.env.example` (commented out).
   "On by default" is revisited after the AQL fuzzing and the leak matrix have shipped in a release.
4. **Name aliases.** Yes: `artifactory.aliases` in rollout PR 2, under the hidden-equals-missing rule, validated at
   startup (targets exist; no collision with real names or `-cache` forms).
5. **Property search.** AND across keys, OR within one key's comma list. Documented with a note that it was not
   verified against a live Artifactory.
6. **Plugin smoke tests.** In `test/live`, from the Gradle Plugin Portal and Maven Central, with exact versions
   pinned and checksums verified.
7. **`api/security/token`.** A later item minting a short-lived, scoped `sy_` key. Until then, `--access-token` and
   `--basic-auth-only` are documented. Shipped after build info, with copy and move (Endpoint tiers, "Later").

Also required of every rollout PR: the gate stays off by default and, when off, the whole surface is unreachable
(the generic `404` at the prefix, the parser never reached); non-generic, non-Maven reads under the prefix are cache
only, as the `404` message and docs/artifactory.md say; and docs/artifactory.md's migration guide grows with each PR.
