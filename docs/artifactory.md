---
title: "Artifactory-compatible API and JFrog CLI"
description: "Point the JFrog CLI and Artifactory scripts at Stashyard: the /artifactory API subset, jf c add, setup-jfrog-cli, keys, aliases and the differences from JFrog."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Artifactory-compatible API and JFrog CLI

Stashyard can answer part of JFrog Artifactory's REST API under `/artifactory/`, so the JFrog CLI (`jf`), the
`setup-jfrog-cli` GitHub Action and scripts written for Artifactory can move to Stashyard with a new URL and key.
The subset is being rolled out in steps ([ADR 0020](adr/0020-artifactory-api.md)). **Today it covers connecting
(`jf c add`, `jf rt ping`), listing repositories, deploying, downloading and deleting files (`jf rt upload`, and
plain `GET`, `PUT` and `DELETE` from scripts), the storage API (file and folder info, listings, and reading,
setting and deleting properties), AQL, so `jf rt download`, `jf rt search`, `jf rt delete`, `jf rt set-props`
and `jf rt delete-props` work, the artifact, GAVC, property and checksum searches, and build-info publishing
(`jf rt build-publish`), recorded as a [Stashyard build](how-to/builds.md), copying and moving files (`jf rt copy`,
`jf rt move`), and `jf c add` with a password, which `jf` trades for a short-lived Stashyard key. The `setup-jfrog-cli` action works with
its automatic build-info publish, and the Gradle and Maven Artifactory plugins deploy, with their build-info
publishing off.**
This page lists exactly what answers now and keeps that list current as each step ships.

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
| `--user owner --password <password> --enc-password=false` | A key from `api/security/token`, as `Authorization: Bearer` | On its first run `jf` trades the password for a key of an hour, then sends the key. See below. |
| `--user owner --password sy_... --basic-auth-only --enc-password=false` | Basic, with the key as the password | For tools that only do Basic. The user name is not checked against the key's owner. |
| `--user owner --password <password> --basic-auth-only --enc-password=false` | Basic, with a local or LDAP password | Works, with lockout as at sign-in, but every request checks the password: prefer a key. |
| (scripts) `X-JFrog-Art-Api: sy_...` | An API key | Only `sy_` keys; ignored when `Authorization` is also sent. |

Without `--basic-auth-only`, `jf` asks `POST api/security/token` for a token on its first command and then sends
that token instead of the password. Stashyard answers with a new API key of the user (named `artifactory
api/security/token` in the portal and `GET /api/v1/tokens`), created with the rules of every key: it has the
permissions of the credentials used, no more (a key made with a read-only or repository-limited key is read-only or
limited too), and it expires within the lifetime asked for (`expires_in`, an hour by default, as `jf` asks), no later
than the key used and within the owner's maximum key lifetime. A key from a CI exchange cannot create one. Each is
audited as `token.create`, marked `"api": "artifactory"`. Keys are not refreshable: the answer has no
`refresh_token`, so `jf` keeps the key until it expires, and then its requests fail with `401` until `jf c add` is
run again. For a configuration that lasts, create a key with the expiry you want and use `--access-token`.

`api/security/token` takes only what Stashyard can honour: `username` must be the caller's own (an admin cannot
create a key for someone else here), `scope` may only be `member-of-groups:*`, `applied-permissions/user` or `api:*`
(the caller's own permissions; the answer's `scope` is always `member-of-groups:*`), and `expires_in` must be a
number of seconds above zero. `refreshable=true`, which `jf` always sends, is accepted and changes nothing. Refreshing
(`grant_type=refresh_token`), `audience`, other fields and a body that is not a form answer `400`.

`--enc-password=false` is needed with a password because Stashyard keeps no encrypted form of passwords:
`api/security/encryptedPassword` answers `409`, which `jf c add` reports as "Your Artifactory server is not
configured to encrypt passwords". JFrog API keys (`AKCp...`) and JFrog access tokens (JWTs) are refused with `401`,
saying to create a Stashyard key: Stashyard cannot verify them. Anonymous access works as elsewhere: repositories
open to anonymous read are listed without credentials.

## setup-jfrog-cli in GitHub Actions

Pass the URL and a key as secrets:

```yaml
- uses: jfrog/setup-jfrog-cli@6675b0cafba62cbd35fa7ea400b8add57b450719 # v5.3.7
  env:
    JF_URL: https://registry.example.org
    JF_ACCESS_TOKEN: ${{ secrets.STASHYARD_KEY }}
  with:
    version: 2.137.0
    download-repository: jfrog-cli-releases # optional: install the CLI through Stashyard
- run: jf rt ping
```

`JF_URL` is the platform URL; `jf` adds `/artifactory/` itself. To install the CLI through Stashyard instead of
from `releases.jfrog.io`, create a `generic` remote repository with the URL
`https://releases.jfrog.io/artifactory/jfrog-cli` and name it in `download-repository`. The action then downloads
`<JF_URL>/artifactory/<repository>/v2/<version>/jfrog-cli-<os>-<arch>/jfrog` with the key, and later runs get the
cached copy. Give a concrete `version`: with `latest`, the action asks for the literal path `v2/[RELEASE]`, which
the remote caches like any other file.

The action names the build after the workflow (`JFROG_CLI_BUILD_NAME`, from `GITHUB_WORKFLOW`) and numbers it with
the run number. Its post step runs `jf rt ping`, then, if a command collected build info, `jf rt build-add-git` and
`jf rt build-publish` (see [Build info](#build-info)), then the job summary. A build name must be 1-128 letters,
digits and `. _ + -`: for a workflow whose name has spaces, set `JFROG_CLI_BUILD_NAME` yourself, or set
`disable-auto-build-publish: true`. The action only warns when the publish fails. Its OIDC sign-in (`oidc-provider-name`) needs `/access/api/v1/oidc/token`, which is planned; use a key
meanwhile, or Stashyard's own [keyless CI](configuration.md#keyless-ci) with each format's client.

Stashyard's CI runs exactly this: the action at the commit above, installing the CLI through such a remote, then
`jf rt ping`, `jf rt upload` with properties, `jf rt download --spec`, `jf rt search --props`, `jf rt set-props`
and `jf rt delete` with the server it configured, and a check that the post step's `jf rt ping` and build-info
publish succeeded (`test/clients/setup-jfrog-cli.sh`).

## Gradle and Maven Artifactory plugins

The JFrog Gradle plugin (`com.jfrog.artifactory`) and Maven plugin (`org.jfrog.buildinfo:artifactory-maven-plugin`)
deploy through `/artifactory/` with their usual settings: the context URL is `https://registry.example.org/artifactory`,
the user name is yours and the password is a Stashyard key. Turn build-info publishing off (`setPublishBuildInfo(false)` in the Gradle
Kotlin DSL; `<publishBuildInfo>false</publishBuildInfo>` in Maven's `<publisher>`): `api/build` is not yet tested
with the plugins' build info. Builds
resolve what they deployed with a plain Maven repository at `https://registry.example.org/artifactory/<repo>` (or
the format's own path, `/maven/<repo>/`).

```kotlin
artifactory {
    publish {
        contextUrl = "https://registry.example.org/artifactory"
        repository {
            repoKey = "libs-release"
            username = "dana"
            password = providers.environmentVariable("STASHYARD_KEY").get()
        }
        defaults { publications("mavenJava") }
        setPublishBuildInfo(false)
    }
}
```

Stashyard's CI deploys a library with each plugin (Gradle plugin 6.0.6 with `artifactoryPublish`, Maven plugin 3.7.1
with `mvn deploy`) to a `maven` and a `generic` repository and resolves it back from both
(`test/live/artifactory_plugins_test.go`). The Maven plugin deploys on `mvn deploy` in place of Maven's own deploy plugin, so the POM needs no
`<distributionManagement>`. Plain `mvn deploy` and `gradle publish` to `/maven/<repo>/` work without either
plugin.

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
| `GET`/`HEAD /artifactory/api/storage/<key>/<path>` | File info, or folder info. See [Storage API](#storage-api). |
| `GET /artifactory/api/storage/<key>/<path>?list[&deep=1&depth=N&listFolders=1&mdTimestamps=1&includeRootPath=1]` | A listing of the files the caller can read (at most `artifactory.listing.maxEntries`, 100,000). Signed-in callers only. |
| `GET /artifactory/api/storage/<key>/<path>?properties[=k1,k2]` | A file's properties, each value as a one-element array; `404` when it has none of them. |
| `PUT /artifactory/api/storage/<key>/<path>?properties=k=v;k2=v2[&recursive=0\|1]`, `DELETE ...?properties=k1,k2` | Sets or deletes properties of a file, or of every file under a folder; one value per key; `204`. |
| `POST /artifactory/api/search/aql` | `items.find(...)` over the files the caller can read, with `.include`, `.sort`, `.offset` and `.limit`. Signed-in callers only. See [AQL](#aql). |
| `GET`/`HEAD /artifactory/api/search/artifact?name=[&repos=]` | Files by name. See [Quick searches](#quick-searches). |
| `GET`/`HEAD /artifactory/api/search/gavc?g=&a=&v=&c=[&repos=]` | Maven files by coordinates. |
| `GET`/`HEAD /artifactory/api/search/prop?k=v1,v2&k2[&repos=]` | Files by property. |
| `GET`/`HEAD /artifactory/api/search/checksum?sha256=\|sha1=\|md5=[&repos=]` | Files by content. |
| `PUT /artifactory/api/build` | Records build info as a closed Stashyard build; `204`. Signed-in callers only. See [Build info](#build-info). |
| `POST /artifactory/api/security/token` | A new API key of the caller, of an hour by default: `{"access_token","expires_in","scope","token_type":"Bearer"}`. Signed-in callers only. See [Connect the JFrog CLI](#connect-the-jfrog-cli). |
| `GET`/`HEAD /artifactory/api/security/encryptedPassword` | `409`: passwords are not encrypted here; use `--enc-password=false`. |
| `POST /artifactory/api/copy/<key>/<path>?to=/<key>/<path>[&dry=1&failFast=1&suppressLayouts=1]` | Copies a file, or the files under a folder, between `generic` and `maven` repositories; `200` with `{"messages":[...]}`. See [Copy and move](#copy-and-move). |
| `POST /artifactory/api/move/<key>/<path>?to=/<key>/<path>[&dry=1&failFast=1&suppressLayouts=1]` | The same, then deletes the source. |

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
  native clients do, and it is then available here too. A folder has no content here (`404`); list it with the
  [storage API](#storage-api).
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
  come at the end of the path. Multi-valued properties (`key=a,b`) answer `400`: they come later. A key given twice
  keeps its last value: `jf rt upload --build-name` in GitHub Actions repeats `vcs.revision` and `vcs.url` (the last
  `vcs.url` ending in `.git`), so the file gets `vcs.url=https://github.com/<org>/<repo>.git`.
  Other methods answer `400` when given matrix parameters (see the warning below about `+`).

- **Delete** (`DELETE`), from `generic` and `maven` local repositories. A file is deleted as on its native path:
  legal holds and releases still protect it. A folder deletes every file under it that the caller can read; the
  caller needs delete on each, checked before any is deleted. A folder with more than
  `artifactory.folderDelete.maxFiles` (10,000) files is left whole, with `409`: delete a deeper path. The bound counts
  every file under the folder, also those the caller cannot read, so that a folder of mostly hidden files costs no
  more to refuse than any other; the `409` tells a caller who can read part of the folder only that it holds more
  files than the bound. A folder of which the caller can read none of the files the bound lets it read answers `404`,
  like one that does not exist, whatever its size. A folder
  delete is not one transaction: a file held by a legal hold stops it with `409`, after the files before it were
  deleted. The files are read, and deleted, in byte order of their paths, by a range of an index that holds the
  folder's files only, so a small folder in a large repository is quick. A whole repository (`DELETE /artifactory/<key>/`) is not deleted here (`400`).

!!! warning "A `+` in a matrix parameter is a space"
    In a matrix parameter's key or value, `+` decodes as a space, as the JFrog CLI encodes a space:
    `;version=1.0+build5` stores `1.0 build5`. Send `%2B` for a literal plus (`;version=1.0%2Bbuild5`). Scripts that
    build deploy URLs by hand must encode it.

With the JFrog CLI:

```sh
jf rt upload "build/*.tar.gz" files-local/app/1.0/ --target-props "build.name=app;build.number=42"
jf rt download "files-local/app/1.0/*.tar.gz" dist/ --flat
jf rt delete files-local/app/1.0/ --quiet
```

`jf rt upload` sends a checksum deploy first for files of 10 KiB or more, then the content when that fails;
`--target-props` (and the CI's `vcs.*` properties `jf` adds by itself) become matrix properties; a property with
several values is refused, and a key sent twice keeps its last value. `jf rt download` and `jf rt delete` find their files with [AQL](#aql) first, then send a
`GET` or `DELETE` for each file. A download checks each file's SHA-1 from AQL (and skips the check for older content
whose SHA-1 is not recorded yet), and skips a file the client already has with the same MD5 and SHA-1. `jf rt delete`
deletes the files one by one: folders are only paths here, so nothing else remains.

### Storage API

`/artifactory/api/storage/<key>/<path>` describes what is stored, in Artifactory's shapes, under the key the client
used (an alias, a name, or `<remote>-cache`). URLs in answers are absolute, made from `server.publicURL`.

- **File info** (`GET`, no query): `uri`, `downloadUri`, `repo`, `path`, `created`, `createdBy`, `lastModified`,
  `modifiedBy`, `lastUpdated`, `size` (a string), `mimeType`, `checksums` and `originalChecksums` (the same values:
  content is verified on upload, never taken from the client). `createdBy` and `modifiedBy` are the user who uploaded
  the file, and are left out for a file a remote cached. `lastModified` and `lastUpdated` are both the file's last
  update, which a change of its properties also moves. `sha1` and `md5` are left out of the checksums of content
  stored before Stashyard recorded them, until the background job has filled them in (as on downloads; the JFrog CLI
  then skips its check).
- **Folder info** (`GET` of a folder, with or without a trailing `/`): `uri`, `repo`, `path`, `created`,
  `lastModified`, `lastUpdated` and `children` (`uri` and `folder` of each name directly under it). Folders are not
  stored: a folder exists only as the prefix of files the caller can read, and its times are the oldest and newest of
  those files. A repository's root (`path` `/`) always exists; an empty repository's has no children and the
  repository's own times. There is no `createdBy` or `modifiedBy` for a folder.
- **Listing** (`?list`): `uri`, `created` and `files`, each with `uri` (relative to the folder), `size` (a number, unlike file
  info's string; `-1` for a folder), `lastModified`, `folder` and, for a file, `sha1` once known and `sha2` (its
  SHA-256). Without `deep=1` it lists the files directly
  under the folder; `listFolders=1` adds the folders; `deep=1` lists every file below, to `depth` levels if given (at
  most 32), and with `listFolders=1` the folders on their way; `mdTimestamps=1` adds `{"properties": <time>}` to
  files that have properties (the file's last update); `includeRootPath=1` adds the folder itself first, as `/`. A
  listing needs a signed-in caller, as in Artifactory (`401` otherwise), and `?list` of a file is `400`.
- **Properties** (`?properties`): `GET` answers `uri` and `properties`, each value as a one-element array (`404` with
  "no properties found" when the file has none of the keys asked for; the JFrog CLI reads that as none). Folders have
  no properties of their own. `PUT ?properties=k=v;k2=v2` (`;` or `|` between properties) sets those keys and keeps
  the file's others; `DELETE ?properties=k1,k2` removes them. A `\` before `,`, `;`, `|`, `=` or `\` makes it part of
  the key or value, as Artifactory documents (send it as `%5C`). A value list (`k=a,b`) or a key given twice answers
  `400`: multi-valued properties come later. On a folder they apply to every file under it that the caller can read
  (`recursive=1`, the default), bounded like a folder delete by `artifactory.folderDelete.maxFiles` (`409` past it,
  nothing changed); `recursive=0` on a folder is `400`. The caller needs annotate on every file, checked before any
  changes (`403`, or `401` to an anonymous caller). Each change goes through the same code as `/api/v1` properties
  and is audited as `artifact.properties`, with `"api": "artifactory"`. Like a folder delete, a change under a folder
  is not one transaction.

What the caller cannot read is absent, exactly as if it did not exist: a file or folder outside the paths the
caller may read answers like a repository that does not exist (`404`, or `401` to an anonymous caller, the same
bytes), and listings and folder info leave such files out of entries, folders and times. The folders a format keeps
for itself (npm's `_npm`, for example) are left out for every caller, in the query itself. A remote's cached files are
listed as `<remote>-cache` only, and only what is cached; `api/storage/<remote>` answers `400` naming the
`-cache` key. A virtual repository stores nothing of its own: its key answers `400`; use a member's.

Listings and folder info are bounded. One with more than `artifactory.listing.maxEntries` (100,000) entries is
refused with `400` before anything is written: list a deeper path. A deep listing with files more than 32 levels
below the folder needs `depth`. Each runs in a read-only transaction with a 10-second statement timeout, and the whole
of it within `artifactory.listing.timeout` (30 s; `400` "query too expensive" past either). For a caller who can read the whole repository, folder info and flat listings come
from one grouping query. For a caller whose grants are limited to some paths, the files under the folder are read and
checked one by one, at most `maxEntries` + 1 of them, whether the caller can read them or not: a folder holding more
is refused with the same `400`, which tells such a caller only that the folder holds more files than the bound, and
the time such a request takes grows with the files under the folder, up to the bound. If the caller can read none of
the files read, the folder answers as one that does not exist (`404`; the root, as an empty repository), so a folder
hidden from the caller does not show it exists by being too large. Only the files under the folder are read, by an
index range scan, however many files the repository holds; a folder info or flat listing still reads every file
below the folder (to group them), so listing a large repository's root can reach the timeout: list a deeper path.

`?lastModified`, `?stats` and `?permissions` answer `400`: they are not supported.

```sh
jf rt curl -s "/api/storage/files-local/app/1.0/"                        # folder info
jf rt curl -s "/api/storage/files-local/app/?list&deep=1&listFolders=1"  # a listing
jf rt curl -s -XPUT "/api/storage/files-local/app/1.0/app.jar?properties=release=yes;team=infra"
jf rt curl -s "/api/storage/files-local/app/1.0/app.jar?properties"
```

`jf rt set-props` and `jf rt delete-props` find their files with [AQL](#aql), then send these requests for each.

### AQL

`POST /artifactory/api/search/aql` takes the part of Artifactory's query language that the JFrog CLI sends for
`jf rt download`, `search`, `delete`, `set-props` and `delete-props`, and that scripts use to find files. The body is
the query, as text. Anonymous callers get `401`, as in Artifactory; a read-only key may search.

```sh
jf rt curl -s -XPOST /api/search/aql -H 'Content-Type: text/plain' \
  -d 'items.find({"repo":"files-local","path":{"$match":"app/*"},"name":{"$match":"*.tar.gz"}}).include("name","repo","path","sha256","size").sort({"$desc":["created"]}).limit(10)'
```

- **Query.** `items.find(<criteria>)`, then at most one each of `.include(...)`, `.sort({"$asc"|"$desc": [...]})`,
  `.offset(n)` and `.limit(n)`, in any order. Only the `items` domain is served.
- **Criteria.** A JSON object. Its members must all hold at the top and inside `$and`; inside `$or`, one of them must
  (as in Artifactory: the JFrog CLI wraps each repository, path and name in an `$and` for that reason). A key may
  appear more than once, as the JFrog CLI sends it. `"field": "value"` is `$eq`; `"field": {"$op": value, ...}` needs
  every operator to hold.
- **Fields.** `repo`, `path`, `name`, `type`, `size`, `created`, `modified`, `updated`, `created_by`, `modified_by`,
  `sha256`, `actual_sha1`, `actual_md5`, and `original_sha1` and `original_md5` (equal to the `actual_` ones: content
  is stored once). `path` is the folder (`.` at the root) and `name` the file name. Text fields take `$eq`, `$ne`,
  `$match` and `$nmatch`; `size` and the times take `$eq`, `$ne`, `$gt`, `$gte`, `$lt` and `$lte` (times as
  `2026-01-02T15:04:05.000Z` or `2026-01-02`). `$match` takes `*` (any characters, `/` included) and `?` (one
  character); everything else matches itself, `%` and `_` included. Matching is case-sensitive.
- **Properties.** `"@key"` with `$eq`, `$ne`, `$match` or `$nmatch`: `$eq` and `$match` hold when the file has the
  property with such a value; `$ne` and `$nmatch` hold when it has no such value (what `jf rt search --exclude-props`
  means). `"@*"` is any key (`{"@*":{"$match":"*"}}`: files with any property, which the JFrog CLI asks for after a
  sorted or limited search); other patterns in a key are refused.
- **Repositories.** A key is resolved as in a request: a name, an alias, or `<remote>-cache` (a remote's cached files;
  the remote's own name works too). Results name a remote's files `<remote>-cache`, and a repository named by an
  alias in a `repo` `$eq` with the alias. `$match` matches any of a repository's keys. A virtual repository named
  by `$eq`, or matched by `$match`, stands for the members the caller can read (members that are virtual repositories
  themselves are expanded in turn); results name each file by its member's key. A member the caller cannot read is
  left out as if the virtual repository did not have it. `$ne` and `$nmatch` do not expand a virtual repository.
- **type.** Only files are stored, so `"type":"file"` and `"type":"any"` match every file and `"type":"folder"`
  nothing: `jf rt delete` of a folder deletes its files one by one.
- **Results.** `{"results": [...], "range": {"start_pos", "end_pos", "total"}}`, plus `limit` with `.limit`. Without
  `.include`, each result has `repo`, `path`, `name`, `type`, `size`, `created`, `created_by`, `modified`,
  `modified_by` and `updated`, as in Artifactory; with it, `repo`, `path` and `name` and the fields named (`"*"` for
  every field). `property` (or `property.*`) adds `properties`, `[{"key", "value"}]`, to files that have any; sorting
  still applies. `actual_sha1` and `actual_md5` are empty for older content until the background job has recorded
  them. `total` counts the results returned. Without `.sort`, results come by repository, then by path in byte order.
- **Not supported** (`400`, naming what): other domains (`builds`, `archive.entries`, `artifact.module.*`,
  `release_artifact`, ...), `.transitive()`, `.distinct()`, `$msp`, `$before`, `$last`, `depth`, a key pattern other
  than `@*`, and unknown fields and operators.

Only what the caller can read takes part. The repositories it can read are found first, and the query reads only
those: naming a repository it cannot read gives the same empty answer as naming one that does not exist, byte for
byte, after the same lookups. Files outside the paths its grants cover and the folders a format keeps for itself
(npm's `_npm`, for example) are left out as the files are read, so they fill no page and count in no total.

AQL is bounded (`artifactory.aql`):

- A query longer than `maxQueryLength` (6,000 bytes) is refused with `400`, as are more than 64 criteria, more than
  16 property criteria, `$and` and `$or` nested more than 8 deep, and more than 8 sort fields.
- An answer holds at most `maxResults` (10,000) results, which is also the default `.limit`. A larger `.limit` is
  lowered to it. When the bound cuts a result short, `range` has Artifactory's `notification` ("AQL query reached the
  search hard limit, results are trimmed."); results cut by the caller's own `.limit` get none. `.offset` plus the
  limit is at most 100,000 (`400` past it).
- A request has `timeout` (10 seconds) in all, for every statement of the read-only transaction it runs in, and answers
  `400` "query too expensive" past it. A sorted query reads its whole window (offset plus limit) in a single statement,
  so its sort runs once. Name the repository and a folder: a `path` (`$eq`, or a `$match` that starts with a fixed
  folder) reads only that folder's range of the index, however many files the repository holds; a query on names
  alone, or on properties alone, reads every file of the repositories it names.
- A query reads at most offset + limit + 100,000 files the caller cannot see (grants limited to some paths, a format's
  folders) beyond those it returns, and a sorted query, which holds its window in memory, at most offset + limit +
  10,000; past that, the result is trimmed with the `notification`. That tells a caller who
  can read part of a repository that more files matched than it can see; nothing more.

### Quick searches

The four quick searches answer `{"results":[{"uri":"<url>/artifactory/api/storage/<key>/<path>"}]}`, the storage
URI of each file found, with Artifactory's media type for each search
(`application/vnd.org.jfrog.artifactory.search.ArtifactSearchResult+json`, `GavcSearchResult`,
`MetadataSearchResult` and `ChecksumSearchResult`). They take anonymous callers, who find what anonymous read allows.

```sh
curl -H "Authorization: Bearer $KEY" "$URL/artifactory/api/search/gavc?g=org.acme&a=lib&repos=libs-release"
curl -H "Authorization: Bearer $KEY" -H 'X-Result-Detail: info, properties' \
  "$URL/artifactory/api/search/checksum?sha1=8f7dfb90f519f645d7870cc3b4e7e48ee9fcdad1"
```

- **artifact.** `name` is required. Without `*` or `?` it matches file names that contain it; with them, it is a
  pattern of the whole file name. Case-sensitive.
- **gavc.** At least one of `g`, `a`, `v` and `c` (classifier), each exact or a `*` and `?` pattern. Maven
  repositories only, by the Maven layout: `<g as folders>/<a>/<v>/<a>-<v>[-<c>].<ext>`, where a unique snapshot's
  file (`<a>-1.0-20261216.101500-3.jar`) belongs to version `1.0-SNAPSHOT`. Files outside the layout, such as
  `maven-metadata.xml`, are not found. `specific` answers `400`: name a virtual repository's members in `repos`.
- **prop.** Every other parameter is a property key. Keys combine with AND; a comma list of values within a key is OR
  (`\,` for a comma in a value); a key with no value matches any value of it. At most 16 values in all (a key with no value counts as one), as
  in AQL, and keys of at most 128 bytes.
- **checksum.** Exactly one of `sha256`, `sha1` and `md5`, in hex, either case. Files whose SHA-1 and MD5 the
  background job has not recorded yet are found by `sha256` only.
- **repos.** A comma list of keys, resolved as in a request (names, aliases, `<remote>-cache`; a virtual repository
  stands for the members the caller can read). Without it, every local repository and remote cache the caller can
  read is searched.
- **X-Result-Detail.** `info` adds each file's information as [file info](#storage-api) gives it (`downloadUri`,
  `repo`, `path`, times, `size`, `mimeType`, `checksums`, ...); `properties` adds `properties`, each value as a
  one-element array, to files that have any. Anything else answers `400`.

The same rules as for AQL apply: a repository the caller cannot read, named in `repos`, answers what a missing one
does; files outside the caller's paths and a format's own folders are never found. The bounds are AQL's
(`artifactory.aql`): at most `maxResults` (10,000) results, past which the answer is cut short with no notice (an
Artifactory quick search has no `range`), and `timeout` (10 seconds), past which the answer is `400` "query too
expensive". A cut-short answer is logged at info ("artifactory quick search cut short"). A GAVC search with only
`v` or `c` can also end early with fewer than `maxResults` results: it reads files by folder, and past 100,000 files
read beyond `maxResults` it stops, keeping what it found. Give `g` and `a`, or name the repositories in `repos`, to
search fewer files. A query string longer than 8 KiB, a name, coordinate or property value longer than 1,024 bytes, or a pattern with
more than 16 `*` and `?`, answers `400`. An artifact or property search reads every file of the
repositories it searches; name them in `repos`. A checksum search reads only the files with that content.

### Rate limits

Each caller has a token bucket on each node: an API key has its own, a user signed in with a password has one, and
anonymous callers, and callers whose credentials fail, share one per client address (an IPv6 client's
`server.clientIPv6PrefixBits` prefix, a /64 by default). A search (`/artifactory/api/search/*`: AQL and the quick
searches) takes a token from `artifactory.search.rate` (50 a second, bursts of 100). That fits a JFrog CLI download
or search spec of 100 patterns at once, which sends one AQL query per pattern, from one service account. Optionally,
`artifactory.rate` limits every request under `/artifactory/`, downloads and uploads included; it is off by
default, because a CI system often makes all its requests with one key. To bound what one client takes of a node
across every API, use the [node-wide limits](configuration.md#denial-of-service-protection) instead: `server.maxConnections` (on by default),
and the optional `server.requestRate` per client address and `server.maxInFlight`. Past either,
the answer is `429` with `Retry-After` in seconds.

The JFrog CLI (through jfrog-client-go) retries an API request, an AQL search included, that gets `429` or a `5xx`,
up to `--retries` times with `--retry-wait-time` between them; it does not read `Retry-After`. A file download or
upload that gets `429` is not retried, so if you turn on `artifactory.rate`, size it for your largest builds. Nodes do not share buckets,
so behind a load balancer a caller can make that many requests to each node. Requests outside `/artifactory/` are
not counted.

### Build info

`PUT /artifactory/api/build`, which `jf rt build-publish` sends, records the build info as a closed
[Stashyard build](how-to/builds.md) ([ADR 0017](adr/0017-build-info-and-promotion.md)), through the same checks as
`POST /api/v1/builds`, including `deploy` on the build name ([build permissions](how-to/builds.md#permissions)). Read it back with `GET /api/v1/builds/<name>/<number>` or `stashyard build get`.

```sh
jf rt upload "dist/*.tar.gz" files-local/app/1.0/ --build-name app --build-number 42
jf rt download "files-local/base/*.tar.gz" deps/ --build-name app --build-number 42
jf rt build-publish app 42 --build-url "$CI_JOB_URL"
```

| Build info field | Stashyard build |
| --- | --- |
| `name`, `number` | The build's name and number: 1-128 letters, digits and `. _ + -`, not starting with `.`, `+` or `-` (otherwise `400`). |
| `started`, `durationMillis` | `startedAt`, and `finishedAt` (`started` plus the duration). |
| `url` | `ciUrl`, which must be an `http` or `https` URL. |
| `vcs[].revision`, `vcs[].url` of the first entry with either (or the older `vcsRevision`, `vcsUrl`) | `vcsRevision`, `vcsUrl`. An SSH remote (`git@host:org/repo.git`, `ssh://git@host/org/repo.git`) is recorded as `https://host/org/repo.git`; any other URL that is not `http` or `https` is left out. |
| `properties` | `properties`: at most 256, values up to 4,096 bytes, no control characters other than newlines and tabs. |
| `modules[].artifacts[]` | The build's artifacts, each at `originalDeploymentRepo` (a key as anywhere under `/artifactory/`, aliases included) and `path`, pinned at its `sha256`. The caller needs deploy on each; the build then protects them from deletes, overwrites and cleanup until it is deleted. |
| `modules[].dependencies[]` | The build's dependencies, recorded by `id` and `sha256`. `jf rt download` sends only `sha1` and `md5`: a `sha1` is matched to a file the caller can read with that sha1, and recorded with its `sha256`. A sha1 that matches no such file, or only content whose sha1 is not recorded yet (content stored before sha1s were kept, until the backfill reaches it), and a dependency with neither checksum, are left out. |
| Everything else (`agent`, `buildAgent`, `issues`, module ids, types and properties, `excludedArtifacts`) | Accepted and ignored. |

A build info body is at most 16 MiB (larger answers `400`), with at most 10,000 artifacts and 10,000 dependencies
across its modules. Publishes count against the search rate limit (`artifactory.search.rate`), and the sha1 matching
of one publish is bounded by `artifactory.aql.timeout`.

The answers differ from Artifactory's in these ways:

- **A build number is recorded once.** Publishing a name and number that exist answers `409`, naming who recorded
  it; Artifactory adds another run under the same number. Use a new number, or ask an administrator to delete the
  old build. `--overwrite` does not help: it deletes through `api/build/delete`, which is not served. Two jobs of
  one workflow run publish under the same name and number (`setup-jfrog-cli` takes the workflow name and run
  number), and so does a re-run: the second gets `409`, which the action reports only as a warning. Give each job its
  own `JFROG_CLI_BUILD_NAME` or `JFROG_CLI_BUILD_NUMBER` (with `${{ github.run_attempt }}` for re-runs).
- **Artifacts need a repository and the stored content.** An artifact without `originalDeploymentRepo` answers `400`;
  one whose `sha256` is not the stored file's answers `409`. A repository the caller cannot read answers like a
  missing one (`404`, or `401` when anonymous); one they can read but not deploy to, `403`.
- **A build names at least one artifact** unless an administrator publishes it, so a number cannot be taken without
  deploying anything.
- **No projects.** `--project` (`?project=`) answers `400`.
- **No reading back through `/artifactory/`.** `GET api/build/...`, `jf rt build-promote`, `build-discard` and the
  other build commands answer `404`; use `/api/v1/builds` and `stashyard build`. The UI link `jf rt build-publish`
  prints (`/ui/builds/...`) does not exist on Stashyard.

Stashyard's CI publishes build info with `jf rt build-publish` (`test/clients/jfrog.sh`) and with the
`setup-jfrog-cli` post step, and checks the recorded build.

### Copy and move

`jf rt copy` and `jf rt move` search with AQL, then copy or move each file with `POST api/copy/<key>/<path>?to=...`
or `api/move/...`. Scripts may name a folder instead, whose files are copied or moved together.

- **A copy is a deploy.** The stored content goes through the target repository's format handler, as an upload does,
  so every check of a deploy applies: deploy permission, the version policy, overwrite rules (a different file at the
  target answers `409`), size limits, quotas, hooks and audit (`artifact.upload`, marked `"api": "artifactory"`). The
  content is still stored once. The file's properties go with it.
- **A move is a copy, then a delete** of the source through its format handler, which needs `delete` on it and
  honours legal holds and release and build pins: a file that cannot be deleted stays, and the answer says the copy
  was made but the source was not deleted.
- **Permissions first, the rest file by file.** Before anything is written, every file is checked for `deploy` on
  the target and, for a move, `delete` on the source, so a request the caller lacks a permission for changes nothing
  (`403`). The other checks of a deploy (overwrite rules, version policy, size, quota, the vulnerability gate) are
  made as each file is copied: one that fails leaves the files copied before it in place, and the answer names it
  and says how many were copied. A copy or move of several files is not all-or-nothing.
- **The vulnerability gate.** A file the gate blocks in its repository is not copied or moved (`403`, with the
  findings, as a download would get): its content would otherwise leave the repository that blocks it. The same
  holds for a checksum deploy, which does not deploy from content the gate blocks (`404`; the client then sends the
  content).
- **Hidden equals missing.** A source or a target the caller cannot read answers exactly like one that does not
  exist (`404`, or `401` when anonymous). A remote's cache (`<remote>-cache`) can be copied from, not moved from or
  copied into.
- **Paths.** `to` names the new path of a file. When it ends with `/`, or is a repository's root, the file goes
  under it with its own name, and a folder goes under it with its own name; otherwise a folder's files go under `to`
  with their paths below the folder. `to` may leave out its leading `/`, as `jf` sends it. A folder copied or moved
  into itself, a file onto itself and a move of a whole repository answer `400`.
- **Bounds.** A folder is at most `artifactory.folderDelete.maxFiles` (10,000) files, the files the caller can read
  among them, as for a folder delete; above that the answer is `409`. Copies and moves count against the search rate
  limit (`artifactory.search.rate`).
- **Parameters.** `dry=1` checks the request as above and writes nothing. `failFast=1` stops at the first file that
  fails; by default the others are still copied. When any file fails, the answer is Artifactory's error shape with
  one error per file that failed (at most 100), its status that of the first, whose message also says how many files
  were copied. `suppressLayouts` is accepted and changes nothing: Stashyard has no repository layouts, so paths are
  never translated.

### Planned

In the order they ship ([ADR 0020, Rollout](adr/0020-artifactory-api.md#rollout)):

1. Multi-valued properties, and OIDC sign-in (`access/api/v1/oidc/token`) for `setup-jfrog-cli`.

Every other path under `/artifactory/api/` answers `404` with `{"errors":[{"status":404,"message":"not found: no
such resource"}]}` today.

## Known differences from Artifactory

| Area | Artifactory | Stashyard |
| --- | --- | --- |
| Credentials | Passwords, API keys, access tokens (JWT) | Stashyard keys (`sy_...`) and passwords; JFrog keys and tokens are refused |
| `jf c add` with a password | Encrypts it, then mints a refreshable token | Needs `--enc-password=false`; the key from `api/security/token` lasts an hour and is not refreshed, so `jf c add` must be run again |
| `api/security/token` | Any user (for admins), scopes, audiences, refresh tokens, tokens that never expire | The caller's own key with the caller's permissions, always expiring; no refresh |
| Copy and move | Any repository types; folders are items; layout translation | Between `generic` and `maven` repositories, file by file through the deploy checks (not all-or-nothing beyond permissions); never a file the vulnerability gate blocks; at most `artifactory.folderDelete.maxFiles` files; no layouts |
| Errors | `{"errors":[{"status","message"}]}` | The same shape, under `/artifactory/` only; `/api/v1` keeps its own |
| Hidden repositories | `403` or `404`, depending on the call | Always the same as missing: `404`, or `401` when anonymous |
| Repository create, update, delete | REST API | Not here: use [config as code](config-as-code.md), `/api/v1` or the [Terraform provider](terraform-provider.md) |
| Users, groups, permissions, replication | REST API | Not here, by design: the models differ ([ADR 0020](adr/0020-artifactory-api.md)) |
| Per-format API paths (`api/npm`, `api/docker`, ...) | Yes | No: native clients use `/<format>/<repo>/` |
| Multipart upload, archive explode | Yes | No; a single `PUT` already streams |
| Downloads of formats other than `generic` and `maven` | Fetched from a remote's upstream | Cache-only: fetch through `/<format>/<repo>/` first |
| Deploy and delete | Any repository type | `generic` and `maven` only; other formats use their clients |
| Checksum deploy | By SHA-1, SHA-256 or MD5 | By SHA-256 only, and only of content the caller can read and the vulnerability gate does not block; it is a server-side copy through the deploy checks, not a link |
| Matrix properties | Several values per key; also filters on `GET` | One value per key, on `PUT` only; a repeated key keeps its last value |
| Folder delete | Any size; deletes the folder too | At most `artifactory.folderDelete.maxFiles` files; folders are only paths, so nothing else remains |
| AQL | Every domain; admins any query | `items` only, for every caller: the subset under [AQL](#aql), bounded by `artifactory.aql` |
| AQL `type` | Files and folders | Files only: `"type":"folder"` matches nothing, and `jf rt delete` of a folder deletes its files |
| AQL property `$ne`, `$nmatch` | Not documented precisely | Hold when the file has no such value, as `--exclude-props` needs |
| AQL `@*` | Any key | Any key; no other key patterns |
| AQL `--transitive`, `--build`, `--bundle`, `--archive-entries` | Yes | `400`: not supported yet |
| Build info | Several runs per number; read, promote and delete under `api/build` | `PUT api/build` only, one run per number, recorded as a Stashyard build; see [Build info](#build-info) |
| Quick searches | A result limit of its own (`artifactory.search.userQueryLimit`) | At most `artifactory.aql.maxResults` (10,000) for every caller, cut short silently |
| Artifact search `name` | Wildcards | A plain name matches as a substring; with `*` or `?`, the whole name |
| GAVC search | Any Maven-layout repository; `specific` for virtual repositories | `maven` repositories, files in the Maven layout only; `specific` answers `400` |
| Property search across several keys | Not documented | All keys must hold (AND); values within a key are alternatives (OR) (not verified against a live Artifactory) |
| Storage API | Files, folders and repositories of every kind; folders are stored items | Files and folders of local repositories and `<remote>-cache`; folders exist only as prefixes of readable files; a virtual or remote key answers `400` |
| Listings | Unbounded; anonymous callers refused | At most `artifactory.listing.maxEntries` entries and, without `depth`, 32 levels; anonymous callers refused |
| `?lastModified`, `?stats`, `?permissions` | Yes | `400`: not supported |
| Item properties | Several values per key; on files, folders and repositories | One value per key; on files only (a folder's apply to the files under it) |
| Folder info | `createdBy`, `modifiedBy`, the folder's own times | No `createdBy` or `modifiedBy`; the times of its oldest and newest readable file |
| `includeRootPath=1` | Includes the root path | Adds the listed folder itself as `/`, first (not verified against a live Artifactory) |
| Prefix | `/artifactory` | `/artifactory`, fixed |
| Cookies | Web UI sessions | Ignored under `/artifactory/`, which closes off cross-site requests |

JFrog and Artifactory are trademarks of JFrog Ltd. They are used here only to identify those products; Stashyard is
not affiliated with or endorsed by JFrog.
