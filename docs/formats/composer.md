---
title: "PHP Composer: private repository and Packagist proxy"
description: "A private Composer repository and Packagist proxy with Stashyard: Composer 2 metadata, zip archives cached from GitHub, composer audit and OSV checks."
---
# PHP packages (Composer)

A Composer repository speaking the Composer 2 metadata protocol: `composer` reads `packages.json`, then
`p2/<vendor>/<name>.json` for each package it needs, and downloads zip archives from the server. `composer audit`
reads advisories from the server too. It is tested with Composer 2. Packages are uploaded with a plain HTTP `PUT`.

Each repository is at `/composer/<repository>`:

```json
{
  "repositories": [
    {"type": "composer", "url": "https://registry.example.org/composer/php"},
    {"packagist.org": false}
  ]
}
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download. Metadata is generated from the stored archives. An archive is immutable unless `local.allowOverwrite` is `true`: uploading a different archive for the same package and version is refused with `409`, while the same archive again succeeds, so a retried upload works. `local.maxUploadSize` caps an archive. |
| remote | A cache of an upstream Composer 2 repository (`https://repo.packagist.org`, a Satis or a private Packagist). Its metadata is cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down. Archive URLs are rewritten to point at the server, which fetches each archive once (from GitHub, GitLab or Bitbucket for Packagist) and keeps it. |
| virtual | Merges the members' metadata, locals first. A package that a local member hosts is served from local members only (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"php-local","format":"composer","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"packagist","format":"composer","kind":"remote",
  "remote":{"url":"https://repo.packagist.org"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"php","format":"composer","kind":"virtual",
  "virtual":{"members":["php-local","packagist"],"defaultDeploy":"php-local"}}'
```

A remote's URL is the upstream repository's root (where its `packages.json` is), which must name a
`metadata-url` on the same host. A private repository authenticates with `remote.username` and `remote.password`
(HTTP basic auth). `remote.include` and `remote.exclude` match package names followed by a slash (`symfony/**`).

### Archives on other hosts

Packagist's metadata points archives at the projects' hosts (`api.github.com`, which redirects to
`codeload.github.com`, `gitlab.com` and `bitbucket.org`). A remote fetches archives only from its upstream's host
and the hosts in `remote.fileHosts`; for `repo.packagist.org` and `packagist.org` those four hosts are the default.
From another host an archive gets none of the remote's credentials and is never fetched over plain http from an
https upstream. When the metadata lists a SHA-1 (`dist.shasum`) the archive must match it; Packagist lists none,
and an archive is kept as first fetched (its reference names a fixed commit).

GitHub limits unauthenticated archive downloads. A remote can hold a GitHub token, sent only to `api.github.com`
(managing the repository is needed; the token is stored sealed with the server's secrets key and never shown):

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT --data-binary "$GITHUB_TOKEN" \
  https://registry.example.org/composer/packagist/github-token
curl -H "Authorization: Bearer $TOKEN" -X DELETE https://registry.example.org/composer/packagist/github-token
```

## Use it

Add the repository to `composer.json` as above, turning Packagist off so every package comes through the server,
and log in once:

```sh
composer config --global http-basic.registry.example.org "$USER" "$API_KEY"
composer require vendor/my-package
composer audit
```

A repository with `anonymousRead` needs no login.

Upload an archive with a `composer.json` at its root (or in its single top-level directory, as GitHub archives
have it). The version is the one in `composer.json`, or the `version` query parameter:

```sh
curl -f -u "$USER:$API_KEY" -T my-package.zip "https://registry.example.org/composer/php/my-package.zip?version=1.0.0"
```

The response names the stored path (`{"path":"vendor/my-package/1.0.0.zip"}`). Versions starting with `dev-` or
ending in `-dev` are listed as development versions (`<name>~dev.json`). A version must be one Composer can read
(`1.0.0`, `v2.1`, `1.0.0-beta2`, a date such as `2024.01.15`, `dev-<branch>` or `<branch>.x-dev`); others, such as
`latest`, are refused with `400`. Its normalized form is listed as `version_normalized`. Delete a version by its archive's path:

```sh
curl -f -u "$USER:$API_KEY" -X DELETE https://registry.example.org/composer/php/dists/vendor/my-package/1.0.0.zip
```

## composer audit

`packages.json` names the server's security advisories API (`/composer/<repository>/api/security-advisories/`),
which answers from the vulnerability gate's Packagist advisories, so `composer audit` works with Packagist turned
off. Each advisory lists its affected versions as a Composer constraint, its CVE, its severity and a link. Packages
whose archives the caller may not read are left out.

## Dependency confusion

Through a virtual repository, a package that any local member hosts is served from local members only: remote
members' versions of it are left out of the merged metadata, and their archives are not fetched. This holds
whatever the caller may read, so a caller who cannot see the local package does not get an upstream one in its
place.

## Repository layout

```
<vendor>/<name>/<version>.zip     a local archive
<vendor>/<name>/<version>-<reference>.zip  a remote's cached archive (or <version>-<hash of its URL>)
_composer/packages.json           a remote's cached root
_composer/p2/<vendor>/<name>.json a remote's cached metadata (and <name>~dev.json)
_composer/github-token            a remote's sealed GitHub token
```

A local archive's `composer.json` (with its version) and SHA-1 are its metadata. Its package URL is
`pkg:composer/<vendor>/<name>@<version>`, which the vulnerability gate checks against Packagist advisories.
Cleanup rules never delete a remote's cached metadata or token.

## Compatibility notes

- Composer 1 (the `providers` protocol) is not supported; remotes need a Composer 2 upstream (`metadata-url`).
- Served metadata is expanded (not minified) and has no `source`: Composer installs from archives only, and
  versions an upstream offers only as a VCS checkout are left out.
- Only zip archives are served.
- A remote leaves out upstream versions Composer cannot read. An upstream root or package document that does not
  parse (or lacks `metadata-url`) never replaces the cached copy; the cached copy is served until the upstream
  sends a valid one.
- A local repository lists its packages in `packages.json` (`available-packages`), so Composer asks it for no
  others; remote and virtual repositories are asked for every package.
