---
title: "Debian and Ubuntu apt packages: private repository and mirror"
description: "Host and mirror Debian and Ubuntu .deb packages with Stashyard: signed InRelease, uploads over HTTP PUT, apt-get proxy caching and OSV vulnerability checks."
---
# Debian and Ubuntu packages (apt)

An apt repository: `apt-get` reads its signed `InRelease` and package indexes and downloads `.deb` packages from
its pool. It is tested with apt 2.6 (Debian bookworm). Packages are uploaded with a plain HTTP `PUT`.

Each repository is an apt archive root at `/apt/<repository>/`, with `dists/` and `pool/` below it, so a
`sources.list` line names it like any Debian mirror:

```
deb [signed-by=/etc/apt/keyrings/stashyard.gpg] https://registry.example.org/apt/debian bookworm main
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download. Its indexes are generated from the stored packages and signed with the repository's own key. A package is immutable unless `local.allowOverwrite` is `true`: uploading a different package to the same pool path is refused with `409`, while the same package again succeeds, so a retried upload works. `local.maxUploadSize` caps a package. |
| remote | A pass-through cache of an upstream archive (a Debian or Ubuntu mirror, or any apt repository). Its release files are passed through unchanged, still signed by the upstream, and cached for `remote.metadataTTL` (default 10 minutes), served from cache if the upstream is down. Index files are checked against the SHA-256 the cached Release lists, and by-hash files are served from the listed file with that SHA-256; packages are fetched once, checked against the SHA-256 and size of the cached Packages file that lists them, and kept. |
| virtual | Its indexes merge the members' packages and are signed with the virtual repository's own key. A package that a local member hosts is served from local members only; remote members' versions of the same name are left out (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"apt-local","format":"apt","kind":"local",
  "local":{"distribution":"debian:12"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"debian-cache","format":"apt","kind":"remote",
  "remote":{"url":"https://deb.debian.org/debian","distribution":"debian:12"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"debian","format":"apt","kind":"virtual",
  "virtual":{"members":["apt-local","debian-cache"],"defaultDeploy":"apt-local"}}'
```

A remote's URL is the upstream archive's root (where `dists/` and `pool/` are). A private archive authenticates
with `remote.username` and `remote.password` (HTTP basic auth). `remote.include` and `remote.exclude` match paths
below the root (`dists/bookworm/**`, `pool/main/**`).

Set `local.distribution` or `remote.distribution` (`debian:12`, `debian:bookworm`, `ubuntu:22.04`) to the release
the repository's packages are for: the vulnerability gate cannot check `.deb` packages without it (see
[Distribution packages](../vulnerabilities.md#distribution-packages-apt-apk-rpm)). A repository holds one release;
a virtual repository may group repositories of several.

### Signing keys

Local and virtual repositories sign their release files with an Ed25519 OpenPGP key derived from the server's
secrets key (`secrets.key` / `STASHYARD_SECRETS_KEY`) and the repository's identity, so every node signs with the
same key without storing it. Serving them needs a secrets key. The public key is at `/apt/<repository>/key.gpg`
(binary, for `signed-by`) and `key.asc` (armored). **Changing the secrets key changes every repository's signing
key**: clients must fetch the new key. To rotate the secrets key and keep the signing keys, set `secrets.derivationKey` to the old key's
derivation key ([Rotating the master key](../how-to/rotate-master-key.md)); a node whose derived keys would change
refuses to start. A remote has no key of its own: clients use the upstream's keyring.

### A remote's trusted keyring

A virtual repository re-signs what its remote members serve, so it vouches for their indexes. Store the
upstream's public keys as a remote's trusted keyring, and its release files must verify against them before they
are used or served:

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT --data-binary @/usr/share/keyrings/debian-archive-keyring.gpg \
  https://registry.example.org/apt/debian-cache/trusted.gpg
```

The keyring may be binary or armored; managing the repository is needed to store or (with `DELETE`) remove it.
Without one, a virtual repository uses a remote member's indexes only if its upstream is https, and so trusts the
upstream's TLS certificate rather than its signature. A plain-http remote without a trusted keyring makes its
virtual repositories' release files fail with `400`.

## Use it

```sh
sudo curl -fsSL -u "$USER:$API_KEY" -o /etc/apt/keyrings/stashyard.gpg https://registry.example.org/apt/debian/key.gpg
echo "deb [signed-by=/etc/apt/keyrings/stashyard.gpg] https://registry.example.org/apt/debian bookworm main" |
  sudo tee /etc/apt/sources.list.d/stashyard.list
printf 'machine registry.example.org/apt/\nlogin %s\npassword %s\n' "$USER" "$API_KEY" |
  sudo tee /etc/apt/auth.conf.d/stashyard.conf
sudo apt-get update && sudo apt-get install my-package
```

apt sends `auth.conf` credentials over plain http only when the `machine` line starts with `http://`
(`machine http://registry.example.org/apt/`).

Upload a package to a distribution and component; the server reads its control file and files it in the pool:

```sh
curl -f -u "$USER:$API_KEY" -T my-package_1.0_amd64.deb \
  https://registry.example.org/apt/debian/upload/bookworm/main/my-package_1.0_amd64.deb
```

The response names the pool path (`{"path":"pool/main/m/my-package/my-package_1.0_amd64.deb"}`). The file name in
the upload URL only needs to end in `.deb`. Uploading the same package to another distribution adds it there
too. Delete a package, from every distribution, by its pool path:

```sh
curl -f -u "$USER:$API_KEY" -X DELETE https://registry.example.org/apt/debian/pool/main/m/my-package/my-package_1.0_amd64.deb
```

## Dependency confusion

Through a virtual repository, a package name that any local member hosts is served from local members only: the
merged indexes leave out remote members' versions of it, and remote packages that provide or replace it or a name
a local package provides (`Provides`, `Replaces`), and pool files of it are not fetched from remotes. This
holds whatever the caller may read, so a caller who cannot see the local package does not get an upstream one in
its place.

## Repository layout

```
pool/<comp>/<prefix>/<source>/<package>_<version>_<arch>.deb   a package (the version without its epoch)
dists/<dist>/...                                               a remote's cached release and index files
_apt/trusted.gpg                                               a remote's trusted keyring
_apt/dates/<dist>[-<view>].json                                a generated distribution's last inputs and date
```

`<prefix>` is the source name's first letter, or its first four for `lib` names, as in Debian. A package's
control file, distributions and MD5 and SHA-1 sums are its metadata. Its package URL is
`pkg:deb/<debian|ubuntu>/<package>@<version>?arch=<arch>&distro=<debian-12>&upstream=<source>`: the distro
qualifier comes from the repository's `distribution` (without it, the vulnerability gate has no advisories for
the package: see [Distribution packages](../vulnerabilities.md#distribution-packages-apt-apk-rpm)), and
`upstream` names the source package when it is not the package itself (with `@<version>` when the source's
version differs); cleanup orders its versions by Debian version rules, and rules that keep the newest versions
keep them in each pool folder and architecture. A remote's pool files fetched without a
listing Packages file (directly, not through an index the server has cached) cannot be checked: they are cached
for `remote.metadataTTL` only, and their package URL is read from their control file when served (file names
drop the epoch). Listings show the pool.
Cleanup rules never delete a remote's release files (`InRelease`, `Release`, `Release.gpg`), its cached `Packages`
files (pool files are checked against them), its keyring or the stored dates; other cached index files may be
deleted, and are fetched again by the digest the Release lists.

## Compatibility notes

- Generated distributions have the components of their packages, always including `main`, and the architectures
  `amd64`, `arm64` and those of their packages. `Architecture: all` packages are listed under every architecture
  (`No-Support-for-Architecture-all: Packages`). A virtual repository also has its remote members' components,
  and lists their packages for the architectures above that the upstream has.
- Only `Packages.gz` is served for generated distributions; the Release lists the uncompressed `Packages` too, as
  apt expects. There are no `Contents`, `Translation` or by-hash files.
- Generated distributions are kept in memory by their inputs (the last eight); a change to a package, or to a
  remote member's Release, regenerates them. A virtual repository over a full Debian archive takes a few seconds
  and a few hundred MiB to regenerate. When the caller may not read everything, its view is filtered by pool
  path and kept for one minute.
- The Release `Date` changes to the current time when the distribution's contents change, and is stored in the
  database, so every node produces the same bytes. It never goes back (after a delete, or a member removed from a
  virtual repository), which would make apt keep a stale index, and never passes the current time, which apt
  refuses. Views filtered for callers who may not read everything take the stored date, or their newest package's
  time if later.
- A remote serves only the index files its upstream's Release lists. A by-hash file is served only while the
  current Release lists a file with that SHA-256 (`404` otherwise; apt fetches the Release again on its next
  update).
- A virtual repository reads a remote member's index files at the SHA-256 its pinned Release gives; if the
  upstream has published since, the Release is fetched again and the distribution rebuilt.
