---
title: "RPM: private dnf and yum repository and mirror"
description: "Host and mirror RPM packages with Stashyard for dnf, yum and zypper: signed repomd.xml, uploads over HTTP PUT, caches of upstream mirrors and OSV checks."
---
# RPM packages (dnf and yum)

An RPM repository: `dnf` (and `yum`, `zypper`) reads its signed `repodata/repomd.xml` and the metadata it lists,
and downloads `.rpm` packages. It is tested with dnf 4 (Rocky Linux 9) and packages built with `rpmbuild`.
Packages are uploaded with a plain HTTP `PUT`.

Every directory of a repository is a repository dnf can use, with `repodata/` below it: the repository's root
lists all its packages, and a directory such as `el9/x86_64` the packages below it. A `.repo` file names it:

```ini
[stashyard]
name=Stashyard
baseurl=https://registry.example.org/rpm/rpms/
username=<user>
password=<API key>
gpgcheck=0
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/stashyard.asc
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download. Its metadata (`primary`, `filelists` and `other`) is generated from the stored packages, and `repomd.xml` is signed with the repository's own key. A package is immutable unless `local.allowOverwrite` is `true`: uploading a different package with the same name, version, release and architecture to the same directory is refused with `409`, while the same package again succeeds, so a retried upload works. `local.maxUploadSize` caps a package. |
| remote | A pass-through cache of an upstream repository (a Rocky Linux, AlmaLinux, Fedora or EPEL mirror, or any RPM repository). Its `repomd.xml` (and `repomd.xml.asc`) is passed through unchanged, still signed by the upstream, and cached for `remote.metadataTTL` (default 10 minutes), served from cache if the upstream is down. The files it lists are served only at the checksum it lists; packages are fetched once, checked against the checksum and size of the cached `primary.xml` that lists them, and kept. |
| virtual | Its metadata merges the members' packages (and passes a remote member's module metadata on), and `repomd.xml` is signed with the virtual repository's own key. A package that a local member hosts is served from local members only; remote members' versions of the same name are left out (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"rpm-local","format":"rpm","kind":"local",
  "local":{"distribution":"rocky:9"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"rocky-baseos","format":"rpm","kind":"remote",
  "remote":{"url":"https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os","distribution":"rocky:9"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"rpms","format":"rpm","kind":"virtual",
  "virtual":{"members":["rpm-local","rocky-baseos"],"defaultDeploy":"rpm-local"}}'
```

A remote's URL is the upstream repository's base URL (where `repodata/` is), as a `.repo` file's `baseurl`
names it; a remote can also serve directories below it. Mirror lists and metalinks are not followed: name a
mirror. A private repository authenticates with `remote.username` and `remote.password` (HTTP basic auth).
`remote.include` and `remote.exclude` match paths below the base (`Packages/**`, `repodata/**`).

Set `local.distribution` or `remote.distribution` (`rocky:9`, `almalinux:9`, or `rhel:9`, `amzn:2023`,
`sles:15.6`, `opensuse-leap:15.6` with the [Trivy DB](../vulnerabilities.md#trivy-db) enabled) to the release the
repository's packages are for: the vulnerability gate cannot check `.rpm` packages without it (see
[Distribution packages](../vulnerabilities.md#distribution-packages-apt-apk-rpm)).

A virtual repository's directory merges the same directory of each member: with remotes of different upstream
repositories (BaseOS and AppStream), the virtual repository's root merges their roots.

### Signing keys

Local and virtual repositories sign `repomd.xml` (`repomd.xml.asc`) with an Ed25519 OpenPGP key derived from the
server's secrets key (`secrets.key` / `STASHYARD_SECRETS_KEY`) and the repository's identity, so every node signs
with the same key without storing it. Serving the metadata needs a secrets key. The public key is at
`repodata/repomd.xml.key` (armored) below any directory; dnf checks it with `repo_gpgcheck=1`. **Changing the
secrets key changes every repository's signing key**: clients must import the new key. To rotate the secrets key and keep the signing keys, set `secrets.derivationKey` to the old key's
derivation key ([Rotating the master key](../how-to/rotate-master-key.md)); a node whose derived keys would change
refuses to start. The server does not sign
packages: uploaded packages keep their own signatures (if any), so set `gpgcheck=1` only if every package is
signed by a key dnf trusts. A remote has no key of its own: clients use the upstream's key, and packages keep the
upstream's signatures (`gpgcheck=1`).

### A remote's trusted keyring

A virtual repository re-signs what its remote members serve, so it vouches for their metadata. Store the
upstream's public keys as a remote's trusted keyring, and its `repomd.xml` must verify against them (with the
upstream's `repomd.xml.asc`) before it is cached, used or served; one that does not verify never replaces the last
good one:

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT --data-binary @/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 \
  https://registry.example.org/rpm/rocky-baseos/trusted.gpg
```

The keyring may be binary or armored; managing the repository is needed to store or (with `DELETE`) remove it.
Without one, a virtual repository uses a remote member's metadata only if its upstream is https, and so trusts
the upstream's TLS certificate rather than its signature. A plain-http remote without a trusted keyring makes its
virtual repositories' metadata fail with `400`.

## Use it

```sh
sudo curl -fsSL -u "$USER:$API_KEY" -o /etc/pki/rpm-gpg/stashyard.asc \
  https://registry.example.org/rpm/rpms/repodata/repomd.xml.key
sudo tee /etc/yum.repos.d/stashyard.repo <<'EOF'
[stashyard]
name=Stashyard
baseurl=https://registry.example.org/rpm/rpms/
username=<user>
password=<API key>
gpgcheck=0
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/stashyard.asc
EOF
sudo dnf install my-package
```

A repository with `anonymousRead` needs no `username` and `password`.

Upload a package into a directory (or the root); the server reads its header and names it
`<name>-<version>-<release>.<arch>.rpm`:

```sh
curl -f -u "$USER:$API_KEY" -T my-package-1.0-1.x86_64.rpm \
  https://registry.example.org/rpm/rpms/el9/my-package-1.0-1.x86_64.rpm
```

The response names the stored path (`{"path":"el9/my-package-1.0-1.x86_64.rpm"}`). The file name in the upload
URL only needs to end in `.rpm`. The header is checked against the signature header's SHA-256, and the payload
against the header's payload digest, when the package has them (`400` otherwise). Delete a package by its path:

```sh
curl -f -u "$USER:$API_KEY" -X DELETE https://registry.example.org/rpm/rpms/el9/my-package-1.0-1.x86_64.rpm
```

## Dependency confusion

Through a virtual repository, a package name that any local member hosts is served from local members only: the
merged metadata leaves out remote members' packages of that name, and those that provide or obsolete it or a
plain name a local package provides, and packages of it are not fetched from remotes. Generated provides (libraries
such as `libfoo.so.1()(64bit)` and file paths) are shared by many packages and hide nothing. This holds whatever the caller may read, so a caller who cannot see the local package does not get an
upstream one in its place.

## Repository layout

```
[<dir>/]<name>-<version>-<release>.<arch>.rpm   a package
[<dir>/]repodata/<file>                         a remote's cached repomd.xml, its signature and the files it lists
_rpm/trusted.gpg                                a remote's trusted keyring
```

A package's header information (dependencies, files, the newest ten changelog entries) is its metadata. Its
package URL is `pkg:rpm/<rocky-linux|almalinux>/<name>@<version>-<release>?arch=<arch>&distro=<rocky-linux-9>`
(with `&epoch=<epoch>` when it has one, and `&upstream=<source package>` when its source RPM has another name): the
namespace and distro qualifier come from the repository's `distribution`, without which the package URL is
`pkg:rpm/<name>@...` and the vulnerability gate has no advisories for it; cleanup orders its versions by RPM
version rules, and rules that keep the newest versions keep them in each directory and architecture. A remote's
packages fetched without a listing `primary.xml` (one of the remote's root, or of a directory whose metadata was
read through the remote) cannot be checked: they are cached for `remote.metadataTTL` only, and checked once a
cached `primary.xml` lists them. Cleanup rules never delete a remote's cached metadata or the trusted keyring.

## Compatibility notes

- Generated metadata is `primary`, `filelists` and `other` (gzip), named by checksum, plus a remote member's
  `modules` (module streams, as AppStream has). There are no SQLite databases, comps groups (`dnf group`),
  `updateinfo` (`dnf updateinfo`) or delta RPMs in a local or virtual repository's metadata; a remote serves all
  its upstream's files.
- Generated metadata is kept in memory by its inputs (the last eight sets); a change to a package, or to a remote
  member's `repomd.xml`, regenerates it. A virtual repository over BaseOS and AppStream takes a few seconds to
  regenerate. When the caller may not read everything, its view is filtered by path and kept for one minute.
  Files of an earlier set stay available while it is in memory, for clients that read `repomd.xml` before a
  change.
- `repomd.xml`'s revision and timestamps never go back, so dnf and mirrors always take new metadata as newer:
  the full view takes the current time when its inputs change, and a filtered view the newest input's time
  (package upload, or upstream metadata), never earlier than the last one. The date is stored with the repository
  (under `_rpm/dates/`), so every node produces the same bytes.
- Upstream packages whose location has an `xml:base` (pointing elsewhere) are left out of a virtual repository's
  metadata and are not checked by a remote.
