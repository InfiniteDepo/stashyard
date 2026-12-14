---
title: "Conan 2: private C and C++ package server and ConanCenter proxy"
description: "A private Conan 2 server and ConanCenter proxy with Stashyard: the v2 REST API with revisions, conan install, upload, search, list and remove, plus OSV checks."
---
# C and C++ packages (Conan 2)

A Conan repository speaking the Conan v2 REST API with revisions: `conan install`, `conan upload`, `conan search`,
`conan list` and `conan remove` work against it. It is tested with Conan 2.

Each repository is a Conan remote at `/conan/<repository>`:

```sh
conan remote add stash https://registry.example.org/conan/conans
conan remote disable conancenter   # every recipe then comes through the repository
conan remote login stash "$USER" -p "$API_KEY"
conan install --requires=zlib/1.3.1 -r stash
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download of recipe and package revisions. A file of a revision is immutable unless `local.allowOverwrite` is `true`: uploading a different file under the same name is refused with `409`, while the same file again succeeds, so a retried or forced upload works. Once a revision's manifest is stored the revision is complete, and a file under a new name is refused with `409` as well, unless [overwrite rules](../how-to/overwrite-rules.md) allow overwriting both that file and the revision's `conanmanifest.txt`. `local.maxUploadSize` caps a file. |
| remote | A cache of an upstream Conan 2 server (`https://center2.conan.io`, Artifactory or another server with the revisions API). Revision lists, package searches and recipe searches are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; a revision's files never change, so they are fetched once and kept. A revision's file list is kept for good once it names the manifest (and `conaninfo.txt` for a package revision); a list without them, from a revision still being uploaded, is cached for `remote.metadataTTL` only. A hash-mode revision must be the summary hash of its `conanmanifest.txt` (the MD5 of its file lines, without the timestamp), or the manifest is refused with `502` and not kept. |
| virtual | Merges the members' revisions, newest first, and their search results. A recipe that a local member hosts is served from local members only (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"conan-local","format":"conan","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"conancenter","format":"conan","kind":"remote",
  "remote":{"url":"https://center2.conan.io"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"conans","format":"conan","kind":"virtual",
  "virtual":{"members":["conan-local","conancenter"],"defaultDeploy":"conan-local"}}'
```

A remote's URL is the upstream remote's URL as Conan would be given it. A private upstream authenticates with
`remote.username` and `remote.password` (HTTP basic auth, which Artifactory accepts on every request).
`remote.include` and `remote.exclude` match `<name>/<version>/<user>/<channel>/` (`zlib/**`); `_` stands for a
missing user or channel. If the upstream redirects file downloads to another host, list it in `remote.fileHosts`.

## Authentication

Repositories are private unless `anonymousRead` is set. Conan asks the server for a token with the user name and
password it is given (`conan remote login`, or `CONAN_LOGIN_USERNAME_<REMOTE>` and `CONAN_PASSWORD_<REMOTE>`).
Give an API key as the password: the server returns the key as the token, which Conan then sends with every
request. A login with an account password is refused, since the server issues no tokens of its own.

## Upload

```sh
conan create .
conan upload "hello/1.0" -r stash -c
```

Conan uploads a revision's files one by one, its `conanmanifest.txt` last. A recipe or package revision exists, and
is listed, once its manifest is stored; its time is when the manifest was stored. Recipe names are lowercase, as
Conan 2 requires. A deploy by checksum alone (Artifactory's `X-Checksum-Deploy`) is answered `404`, so Conan sends
the file. `conan remove <ref> -r stash` deletes a revision, its binaries, a package revision or every revision of a
reference.

## Searching

`conan search <pattern>` matches recipe names when the pattern has no `/` (`zlib`, `zlib*`), and whole references
otherwise (`zlib/1.*`), ignoring case. `conan list "<ref>:*"` lists a revision's packages with the settings and
options from their `conaninfo.txt`.

## Mixing local and remote packages

When a virtual repository has a local member that hosts a recipe name (any version, user or channel), the remote
members' revisions and search results for that name are left out, and their files are not fetched. This holds
whatever the caller may read, and through nested virtual repositories. It stops an upstream from serving a newer
revision in the place of a private recipe (dependency confusion).

## Storage layout

```
<name>/<version>/<user>/<channel>/<rrev>/export/<file>                  a recipe revision's files
<name>/<version>/<user>/<channel>/<rrev>/package/<pkgid>/<prev>/<file>  a package revision's files
_conan/...                                                              a remote's cached API documents
```

Each file's package URL is `pkg:conan/<name>@<version>?rrev=<rrev>` (with `user`, `channel` and `prev` when they
apply), which the vulnerability gate checks against ConanCenter advisories. Cleanup rules never delete a remote's
cached documents.

## Cleanup

Cleanup works on whole revisions. A recipe revision is everything under `<rrev>/`, its binaries included; a package
revision is everything under `package/<pkgid>/<prev>/`. `keepLatest` keeps the newest versions of a reference (by
Conan version order), the newest recipe revisions of a version and the newest package revisions of a binary: each
level is ranked on its own and a rule deleting at any level removes that revision as a whole. A rule matching only
some files of a revision (`**/conan_export.tgz`) deletes nothing, since a revision missing a file would be broken;
the run reports those files as protected. A legal hold on any file keeps its revision.

## Compatibility notes

- Conan 1 (the v1 API without revisions) is not supported; `v1/ping` only announces the revisions capability.
