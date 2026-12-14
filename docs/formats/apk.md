---
title: "Alpine apk packages: private repository and mirror"
description: "Host and mirror Alpine Linux apk packages with Stashyard: signed APKINDEX, uploads over HTTP PUT, remote caches of Alpine mirrors and OSV vulnerability checks."
---
# Alpine packages (apk)

An apk repository: `apk` reads its signed `APKINDEX.tar.gz` and downloads `.apk` packages next to it. It is tested
with apk-tools 2.14 (Alpine 3.20) and packages built with `abuild`. Packages are uploaded with a plain HTTP `PUT`.

Each repository is a mirror root at `/apk/<repository>/`, with `<branch>/<repository>/<arch>/` below it as on an
Alpine mirror, so an `/etc/apk/repositories` line names it like any mirror:

```
https://registry.example.org/apk/alpine/v3.20/main
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download. Its indexes are generated from the stored packages and signed with the repository's own key. A package is immutable unless `local.allowOverwrite` is `true`: uploading a different package with the same name, version and architecture to the same branch and repository is refused with `409`, while the same package again succeeds, so a retried upload works. `local.maxUploadSize` caps a package. |
| remote | A pass-through cache of an upstream mirror (`https://dl-cdn.alpinelinux.org/alpine`, or any apk repository). Its indexes are passed through unchanged, still signed by the upstream, and cached for `remote.metadataTTL` (default 10 minutes), served from cache if the upstream is down. Packages are fetched once, checked against the checksum and size of the cached index that lists them and against the data hash their control section names (`datahash`, as apk checks it), and kept. |
| virtual | Its indexes merge the members' packages and are signed with the virtual repository's own key. A package that a local member hosts is served from local members only; remote members' versions of the same name are left out (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"apk-local","format":"apk","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"alpine-cache","format":"apk","kind":"remote",
  "remote":{"url":"https://dl-cdn.alpinelinux.org/alpine"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"alpine","format":"apk","kind":"virtual",
  "virtual":{"members":["apk-local","alpine-cache"],"defaultDeploy":"apk-local"}}'
```

A remote's URL is the upstream mirror's root (where the branch directories such as `v3.20/` are). A private
mirror authenticates with `remote.username` and `remote.password` (HTTP basic auth). `remote.include` and
`remote.exclude` match paths below the root (`v3.20/**`, `*/main/**`).

The vulnerability gate checks a package against the advisories of the Alpine release whose branch it is under
(`v3.20/`). For packages under another branch (`edge/`, or a name of your own), set `local.distribution` or
`remote.distribution` to the release they are for (`alpine:v3.20`); it takes precedence over the path. See
[Distribution packages](../vulnerabilities.md#distribution-packages-apt-apk-rpm).

### Signing keys

Local and virtual repositories sign their indexes with an RSA key of their own, generated on first use and stored
sealed with the server's secrets key (`secrets.key` / `STASHYARD_SECRETS_KEY`), so every node signs with the same
key. Serving indexes needs a secrets key. The public key is at `/apk/<repository>/keys/stashyard-<repository>.rsa.pub`;
apk finds a key by the file name in the index's signature, so install it in `/etc/apk/keys` under that name.
Indexes are signed with SHA-256 (`.SIGN.RSA256.`), which apk-tools reads since 2.12. A remote has no key of its
own: clients use the upstream's keys (Alpine's are in `/etc/apk/keys` already).

### A remote's trusted keys

A virtual repository re-signs what its remote members serve, so it vouches for their indexes. Store the
upstream's public keys as a remote's trusted keys, and its indexes must verify against one of them before they
are cached, used or served; an upstream index that does not verify never replaces the last good one, which is
served meanwhile:

```sh
for k in /etc/apk/keys/*.pub; do
  curl -H "Authorization: Bearer $TOKEN" -X PUT --data-binary @"$k" \
    "https://registry.example.org/apk/alpine-cache/trusted/$(basename "$k")"
done
```

A key is a PEM public key stored under the file name the upstream's signatures name; managing the repository is
needed to store or (with `DELETE`) remove one. Without trusted keys, a virtual repository uses a remote member's
indexes only if its upstream is https, and so trusts the upstream's TLS certificate rather than its signature. A
plain-http remote without trusted keys makes its virtual repositories' indexes fail with `400`.

## Use it

```sh
sudo curl -fsSL -u "$USER:$API_KEY" -o /etc/apk/keys/stashyard-alpine.rsa.pub \
  https://registry.example.org/apk/alpine/keys/stashyard-alpine.rsa.pub
echo 'https://$USER:$API_KEY@registry.example.org/apk/alpine/v3.20/main' | sudo tee -a /etc/apk/repositories
sudo apk update && sudo apk add my-package
```

apk takes credentials from the repository URL (write your user name and API key in place of `$USER:$API_KEY`);
a repository with `anonymousRead` needs none.

Upload a package to a branch and repository; the server reads its `.PKGINFO` (and checks the data section against
its `datahash`, when it has one) and files it by architecture:

```sh
curl -f -u "$USER:$API_KEY" -T my-package-1.0-r0.apk \
  https://registry.example.org/apk/alpine/v3.20/main/my-package-1.0-r0.apk
```

The response names the stored path (`{"path":"v3.20/main/x86_64/my-package-1.0-r0.apk"}`). The file name in the
upload URL only needs to end in `.apk`. Delete a package by its path:

```sh
curl -f -u "$USER:$API_KEY" -X DELETE https://registry.example.org/apk/alpine/v3.20/main/x86_64/my-package-1.0-r0.apk
```

## Dependency confusion

Through a virtual repository, a package name that any local member hosts is served from local members only: the
merged indexes leave out remote members' packages of that name, and those that provide or replace (`p:`, `r:`) it
or a plain name a local package provides, and packages of it are not fetched from remotes. Generated provides
(`so:`, `cmd:` and `pc:` names) are shared by many packages and hide nothing. This holds whatever the caller may read, so a caller who cannot see the local
package does not get an upstream one in its place.

## Repository layout

```
<branch>/<repository>/<arch>/<name>-<version>.apk   a package (noarch packages under noarch/)
<branch>/<repository>/<arch>/APKINDEX.tar.gz        a remote's cached index
_apk/key                                            a local or virtual repository's sealed signing key
_apk/trusted/<name>                                 a remote's trusted keys
```

A package's index entry (from its `.PKGINFO`, with its checksum and size) is its metadata. Its package URL is
`pkg:apk/alpine/<name>@<version>?arch=<arch>&distro=<alpine-3.18>&upstream=<origin>`: the release is the
repository's `distribution`, or else the release branch of the package's path (`v3.18/...`, or the end of a
remote's URL); a package with neither (under `edge/`, say) has none, so the vulnerability gate has no advisories
for it (see [Distribution packages](../vulnerabilities.md#distribution-packages-apt-apk-rpm)). `upstream` names
the origin package when it is not the package itself; cleanup orders its versions by Alpine version rules. A remote's packages fetched without a
listing index (directly, not through an index the server has cached) cannot be checked: they are cached for
`remote.metadataTTL` only, and checked once a cached index lists them. Rules that keep the newest versions keep
them in each branch, repository and architecture. Cleanup rules never delete a remote's cached indexes (packages are checked against
them), the signing key or the trusted keys.

## Compatibility notes

- Generated indexes exist for any `<branch>/<repository>/<arch>` and list that architecture's packages and the
  `noarch` ones; a `noarch` package is also downloaded under any architecture's directory. The package signature
  is not needed: apk checks a package from a signed index by the checksum the index lists.
- Generated indexes are kept in memory by their inputs (the last sixteen); a change to a package, or to a remote
  member's index, regenerates them. When the caller may not read everything, its view is filtered by path and
  kept for one minute.
- Indexes are signed only with SHA-256; apk-tools older than 2.12 (Alpine 3.13) cannot verify them.
- apk-tools 3 (`.adb` indexes) is not supported.
