---
title: "Bazel module registry (Bzlmod) and BCR proxy"
description: "Host Bazel modules and proxy the Bazel Central Registry with Stashyard: a Bzlmod registry for bazel build, with local, remote and virtual repositories."
---
# Bazel modules (Bzlmod registry)

A Bazel repository is a Bzlmod registry, laid out as the [Bazel Central Registry](https://bcr.bazel.build) (BCR)
is, so Bazel resolves `bazel_dep` modules from it and downloads their source archives through it. It is tested with
Bazel 9.0.

Each repository is a registry at `/bazel/<repository>`. List it with `--registry` in `.bazelrc`. Bazel uses the
registries in order, module version by module version, so keep the BCR after it for the modules Bazel's own
built-in modules depend on (`rules_cc`, `platforms` and others), unless the repository is a virtual one with a
remote of the BCR, which serves those too:

```sh
# .bazelrc
common --registry=https://registry.example.org/bazel/bazels
common --registry=https://bcr.bazel.build
```

Bazel sends the credentials in `~/.netrc` for the registry's host as basic auth, for registry files and archives
alike:

```
machine registry.example.org
login <user>
password <your API key>
```

A [credential helper](https://bazel.build/reference/command-line-reference#flag--credential_helper) that answers
with an `Authorization: Bearer <your API key>` header works as well. Then depend on modules as usual:

```python
# MODULE.bazel
bazel_dep(name = "rules_foo", version = "1.0.0")
```

| Kind | Behaviour |
| --- | --- |
| local | Modules you publish (`POST /api/modules`): their source archives, with the registry files made from them. |
| remote | A cache of another registry, such as the BCR. A module's `metadata.json` is cached for `remote.metadataTTL` (default 10 minutes); a version's `MODULE.bazel`, `source.json`, patches and overlay files, and its source archive, are fetched once and kept, after they are checked (below). |
| virtual | A module's versions from all members, local members first. A module that a local member has is served from local members only (see below). Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"bazel-local","format":"bazel","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"bcr","format":"bazel","kind":"remote",
  "remote":{"url":"https://bcr.bazel.build"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"bazels","format":"bazel","kind":"virtual",
  "virtual":{"members":["bazel-local","bcr"],"defaultDeploy":"bazel-local"}}'
```

A remote's `remote.url` is the registry's URL, which `modules/...` paths are appended to: `https://bcr.bazel.build`
for the BCR, or `https://<host>/bazel/<repository>` for another Stashyard. `remote.include` and `remote.exclude`
match `<name>/` (`rules_*/**`).

## Source archives through a remote

A `source.json` names where a version's source archive is, often on the module's own site rather than on the
registry. A remote serves `source.json` with the archive's `url` pointed at itself, so Bazel downloads the archive
through Stashyard, when the archive's URL is

- on the upstream registry's own host (with the upstream's credentials), or
- a URL on a host `remote.fileHosts` lists (without them), over https, or plain http only from a plain http
  upstream. For a remote of `bcr.bazel.build` that lists none,
  these are `github.com`, `codeload.github.com`, `objects.githubusercontent.com` and
  `release-assets.githubusercontent.com`, where most BCR modules' archives are.

Any other archive, and a `git_repository` source, is left where the upstream says: Bazel
downloads it from there itself, and still checks its integrity. Add a module's archive host to `remote.fileHosts`
to have it cached too. The `mirror_urls` of an archive served through Stashyard are dropped, and so are the
`mirrors` of the upstream's `bazel_registry.json`: Bazel would try them before the server.

A remote checks what it caches against the `source.json` it came with: a source archive, patch or overlay file must
match the `integrity` given for it (SHA-256, SHA-384 or SHA-512), or it is answered with `502` and not cached. A
`metadata.json` without a list of versions is refused the same way, and so is a `source.json` of type `local_path`,
which would point Bazel at a directory on its own machine; versions Bazel could not read are left out.

## The registry

| Request | Answer |
| --- | --- |
| `GET /bazel_registry.json` | The registry's settings: no mirrors. |
| `GET /modules/<name>/metadata.json` | A module's versions, oldest first, its `yanked_versions`, and from a remote the upstream's other fields (`homepage`, `maintainers`, `repository`, ...). |
| `GET /modules/<name>/<version>/MODULE.bazel` | A version's module file. |
| `GET /modules/<name>/<version>/source.json` | Where a version's source archive is (`url`), its `integrity` and `strip_prefix`, and from a remote its patches and overlay. |
| `GET /modules/<name>/<version>/patches/<file>` | A patch a remote version's `source.json` names. |
| `GET /modules/<name>/<version>/overlay/<path>` | An overlay file a remote version's `source.json` names (dot files such as `.bazelrc` too). |
| `GET /files/<name>/<version>/<file>` | A version's source archive, through the vulnerability gate. |
| `POST /api/modules` | Publishes a module version (below). |
| `DELETE /modules/<name>/<version>` | Deletes a version from a local repository (`delete` permission). |

Every path is under the repository's URL. A module or version that the repository does not have is a `404`, which
tells Bazel to try the next registry. Errors are JSON, with the message in `error`. Bazel records the hashes of the
registry files it reads in `MODULE.bazel.lock`; a repository serves the same bytes for a version every time, as long
as its URL (`server.publicURL`) stays the same.

## Publish

Make a `.tar.gz` of the module's source, with its `MODULE.bazel` at the top or in one top directory (as
`git archive --prefix` and GitHub's release archives have it), and post it:

```sh
git archive --format=tar.gz --prefix=my_module-1.0.0/ -o my_module-1.0.0.tar.gz v1.0.0
curl -f -u "$USER:$API_KEY" -F file=@my_module-1.0.0.tar.gz \
  https://registry.example.org/bazel/bazels/api/modules
```

The upload is a multipart form with a `file` field, or the archive itself as the body (as the portal's Upload tab
sends it). The archive's `MODULE.bazel` must call `module()` once, with its `name` (lowercase letters, digits, `.`,
`-` and `_`, starting with a letter) and `version` as literal strings; it is read as data, never run. A registry
module declares its version: set it in `module()` before you archive the source (release tooling such as
publish-to-bcr does). `MODULE.bazel` files deeper in the archive are other modules (examples, tests) and do not
count. When `MODULE.bazel` is in a top directory, every entry must be in it, and `source.json` strips it
(`strip_prefix`).

The registry files are made from the archive: `MODULE.bazel` is the archive's own, and `source.json` gives the
archive's URL on the repository and its SHA-256 `integrity`. A version is immutable unless `local.allowOverwrite`:
publishing the same archive again succeeds, another is refused with `409`. Publishing needs `deploy` on the
repository and on the version's path (`<name>/<version>/...`); deleting needs `delete` on both. Both refuse
anonymous callers first.

Published modules have no patches or overlay files: put the module as it should build in the archive.

## Mixing local and remote repositories

When a virtual repository has a local member that has a module, the remote members' versions of it are never
offered, and their files are not fetched. This holds whatever the caller may read, and through nested virtual
repositories. It stops an upstream from serving its own `my_module` in the place of yours (dependency confusion).

## Permissions

Reading a version's registry files needs `read` on `<name>/<version>/`; its archive, on its path. A module's
`metadata.json` lists only the versions the caller may read.

## Vulnerabilities

OSV has no Bazel ecosystem, so the vulnerability gate holds no advisories for modules. A version's source archive
is an artifact like any other for cleanup, legal holds and properties, and with archive scanning on, it is
content-scanned with Trivy.

## Storage layout

```
<name>/<version>/<name>-<version>.tar.gz   a published module's source archive
<name>/<version>/<file>                    a remote's cached source archive, named as upstream
_bazel/remote/<name>/...                   a remote's cached registry files, patches and overlay files
```

An archive's package URL is `pkg:bazel/<name>@<version>`. Cleanup rules never delete a remote's cached registry
files, and `keepLatest` keeps a module's newest versions, in Bazel's version order (a pre-release before its
release, `1.10` after `1.9`).

## Compatibility notes

- A remote refuses modules whose `source.json` is of type `local_path` (`502`): they only make sense in a registry
  on the same machine.
- A file stored at a module archive's path by other means than a publish (without the metadata a publish records)
  is not a module version: the registry answers `404` for it.
- Yanking from a local repository is not supported: delete the version instead.
- `bazel mod` and `bazel fetch` read the same files as `bazel build` and work the same way.
