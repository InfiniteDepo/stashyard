---
title: "Rust Cargo crates: private registry and crates.io proxy"
description: "A private Cargo registry and crates.io proxy with Stashyard: the sparse index protocol, cargo publish, yank and search, caching and vulnerability blocking."
---
# Rust crates (Cargo sparse registry)

A Cargo registry using the [sparse index protocol](https://doc.rust-lang.org/cargo/reference/registry-index.html):
build through the index, and publish, yank and search with `cargo`. It is tested with stable cargo.

Each repository is a registry whose index is `sparse+https://registry.example.org/cargo/<repository>/index/`.

| Kind | Behaviour |
| --- | --- |
| local | Publish, yank, unyank and download. A version is immutable unless `local.allowOverwrite` is `true`: publishing a different crate with the same name and version is refused with `409`, while the same crate again succeeds, so a retried publish works. Build metadata does not make a new version (`1.0.0+a` is `1.0.0`). `local.maxUploadSize` caps a crate. |
| remote | Builds through a cache of an upstream sparse registry (`https://index.crates.io/`, or any sparse index). The upstream's `config.json` and each crate's index file are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; crates are fetched once, checked against the checksum in the index, and kept. |
| virtual | Index files merge the members' entries. A crate that a local member hosts is served from local members only; remote members' versions of the same name are left out (see below). Any other crate's versions come from the members that have it, the first member to list a version serving it. Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"crates-local","format":"cargo","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"crates-io","format":"cargo","kind":"remote",
  "remote":{"url":"https://index.crates.io/"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"crates","format":"cargo","kind":"virtual",
  "virtual":{"members":["crates-local","crates-io"],"defaultDeploy":"crates-local"}}'
```

A remote's URL is the upstream's sparse index root, without `sparse+`. A private registry authenticates with
`remote.username` and `remote.password` (HTTP basic auth). `remote.include` and `remote.exclude` match crate
folders, which are folded names: lower case, with `_` written as `-` (`example-*/**` also matches `Example_Tool`).

The upstream's `config.json` names where crates are downloaded (its `dl` template). That address must be on the
index's own host or on a host listed in `remote.fileHosts` (default for `index.crates.io`: `static.crates.io`);
another host never gets the remote's credentials, nor is reached over plain http from an https index.

## Use it

`~/.cargo/config.toml`, replacing crates.io so that every dependency comes through Stashyard:

```toml
[registries.stashyard]
index = "sparse+https://registry.example.org/cargo/crates/index/"

[registry]
global-credential-providers = ["cargo:token"]

[source.crates-io]
replace-with = "stashyard"
```

```sh
echo "$API_KEY" | cargo login --registry stashyard
cargo publish --registry stashyard          # with publish = ["stashyard"] in Cargo.toml
cargo yank --registry stashyard --version 1.0.0 my-crate
cargo yank --registry stashyard --version 1.0.0 --undo my-crate
cargo search --registry stashyard my-crate
```

A repository without `anonymousRead` tells cargo in its `config.json` that every request needs a token
(`auth-required`), so cargo sends it when building too; that needs a credential provider, such as `cargo:token`
above. Cargo sends the API key as is in `Authorization`, which Stashyard accepts.

Permissions name folded folders too. Publishing needs the deploy permission on the crate's folder (`my-crate/`) in
the repository published to and in the virtual repository's deploy target, and is refused with `401` before the
crate is read when no token is sent; yanking needs delete. A yanked version stays in the index, marked yanked, and
can still be downloaded, so existing lockfiles keep building.

## Dependency confusion

A virtual repository that has both a local and a remote member serves a locally hosted crate from local members
only: if `crates-local` hosts `my-crate`, a `my-crate` published on crates.io, at any version, is not offered by
`crates`, and neither is `my_crate` or `My-Crate`, which crates.io treats as the same name. This holds whatever the
caller may read.

## Repository layout

| Path | Contents |
| --- | --- |
| `<folded>/<version>/<folded>-<version>.crate` | A version, with its index entry (and description) as metadata |
| `<name>/_cargo/index` | A remote's cached index file (the name in lower case, as cargo asked for it) |
| `_cargo/config.json` | A remote's cached upstream configuration |

Crate folders are folded names (`my_crate` is in `my-crate/`); versions are stored without build metadata. A
version is one file, its index entry kept with it, so cleanup never splits it. The `_cargo` folders are hidden in
listings and never removed by cleanup rules. Crates carry a package URL (`pkg:cargo/<name>@<version>`) for the
[vulnerability gate](../vulnerabilities.md) and cleanup by version.

## Compatibility notes

- Crate names are refused if they differ from a published name only in `-` and `_`, or in case, as crates.io does.
- A published crate must be a gzipped tarball whose entries are all under `<name>-<version>/`, with a
  `Cargo.toml`.
- Index entries keep the dependencies' `registry` field as cargo sent it: dependencies published from crates.io
  name crates.io's index, which the `replace-with` above sends through Stashyard.
- Features using the `dep:` or `?` syntax go in the entry's `features2` (with `"v":2`), as on crates.io.
- Search covers crates stored or cached here, matching names that contain every query term (`-` and `_` alike);
  it does not ask upstreams. Yanked versions are left out of it.
- Owners (`cargo owner`) and the git index protocol are not supported.
