---
title: "Conda: private channel and conda-forge proxy"
description: "Host conda packages and proxy conda-forge or other channels with Stashyard: repodata.json and .zst, .conda and .tar.bz2 packages, for conda and mamba clients."
---
# Conda packages (conda, mamba)

A conda channel: `conda` (and `mamba`) read `<subdir>/repodata.json` (or `repodata.json.zst`) and download
`.conda` and `.tar.bz2` packages next to it. It is tested with conda from the Miniforge image. Packages are
uploaded with a plain HTTP `PUT`.

Each repository is a channel at `/conda/<repository>/`, with one directory per subdir (platform) below it
(`noarch/`, `linux-64/`, `osx-arm64/`, ...), as on any channel:

```
https://registry.example.org/conda/condas
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download. Its `repodata.json` is generated from the stored packages. A package is immutable unless `local.allowOverwrite` is `true`: uploading a different package with the same file name to the same subdir is refused with `409`, while the same package again succeeds, so a retried upload works. `local.maxUploadSize` caps a package. |
| remote | A pass-through cache of an upstream channel (`https://conda.anaconda.org/conda-forge`, or any channel). Its `repodata.json`, `repodata.json.zst`, `current_repodata.json` and `channeldata.json` are passed through unchanged and cached for `remote.metadataTTL` (default 10 minutes), served from cache if the upstream is down. Packages are fetched once, checked against the SHA-256 (or MD5) and size their subdir's `repodata.json` lists, and kept. |
| virtual | Its `repodata.json` merges the members' records. A package that a local member hosts is served from local members only; remote members' packages of the same name are left out (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"conda-local","format":"conda","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"conda-forge","format":"conda","kind":"remote",
  "remote":{"url":"https://conda.anaconda.org/conda-forge"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"condas","format":"conda","kind":"virtual",
  "virtual":{"members":["conda-local","conda-forge"],"defaultDeploy":"conda-local"}}'
```

A remote's URL is the upstream channel (where the subdir directories are). A private channel authenticates with
`remote.username` and `remote.password` (HTTP basic auth). `remote.include` and `remote.exclude` match paths below
the channel (`noarch/**`, `linux-64/**`).

## Use it

```sh
conda config --add channels https://$USER:$API_KEY@registry.example.org/conda/condas
conda config --remove channels defaults
conda install my-package
```

conda takes credentials from the channel URL (write your user name and API key in place of `$USER:$API_KEY`); a
repository with `anonymousRead` needs none. `--override-channels -c <url>` uses the channel for one command.

Upload a package built with `conda-build` or `rattler-build`; the server reads its `info/index.json` and files it
under the subdir it names:

```sh
curl -f -u "$USER:$API_KEY" -T my-package-1.0-0.conda https://registry.example.org/conda/condas/my-package-1.0-0.conda
```

The response names the stored path (`{"path":"noarch/my-package-1.0-0.conda"}`). The file name in the upload URL
only needs to end in `.conda` or `.tar.bz2`; uploading to `<subdir>/<file>` checks that the package is for that
subdir. Delete a package by its path:

```sh
curl -f -u "$USER:$API_KEY" -X DELETE https://registry.example.org/conda/condas/noarch/my-package-1.0-0.conda
```

## Dependency confusion

Through a virtual repository, a package name that any local member hosts is served from local members only: the
merged `repodata.json` leaves out remote members' packages of that name (by the name in each record, and records
whose name, version or build differ from their file name), and packages of it are not fetched from remotes. This holds whatever the caller may read, so a caller who cannot see the local package does not get an
upstream one in its place.

## Repository layout

```
<subdir>/<name>-<version>-<build>.conda      a package (or .tar.bz2)
<subdir>/repodata.json[.zst]                 a remote's cached repodata
channeldata.json                             a remote's cached channel data
```

A package's `repodata.json` record (its `info/index.json` with its MD5, SHA-256 and size) is its metadata. Its
package URL is `pkg:conda/<name>@<version>?build=<build>&subdir=<subdir>&type=<conda|tar.bz2>`; the vulnerability
gate has no conda advisories, and cleanup orders its versions by conda's version order, per subdir. A remote's packages that no cached
`repodata.json` lists cannot be checked: they are cached for `remote.metadataTTL` only, and checked once a cached
`repodata.json` lists them. Cleanup rules never delete a remote's cached repodata (packages are checked against it).

## Compatibility notes

- Local and virtual channels serve `repodata.json` and `repodata.json.zst` (the same document; conda 23.3 and
  later prefer the zstd form) and `current_repodata.json` (the full document); `repodata.json.bz2` is `404`, so
  clients fall back to the others. They have no `channeldata.json`; conda does not need it to install.
- A remote reads its upstream's `repodata.json.zst` when the upstream has one, which is several times smaller, and
  `repodata.json` otherwise. A virtual repository streams the members' records into
  its merged document, so a channel the size of conda-forge never sits in memory unpacked; the first merge after a
  change takes a while (about two minutes over conda-forge's `linux-64` and `noarch`).
- Generated documents are kept in memory zstd-compressed by their inputs (the last eight); a change to a package,
  or to a remote member's `repodata.json`, regenerates them. They are built once for every caller; when the caller
  may not read everything, its view is filtered by path from that document and kept for one minute.
- A remote's upstream index files must decode (repodata as repodata, from its compressed form, and
  `channeldata.json` as JSON) before they replace the cached copy; one that does not keeps the last good copy in
  use.
- `repodata.json` sharding (CEP 16) and patch instructions are not generated; remote records already carry the
  upstream's patches.
- The `.conda` format is read as conda-package-handling writes it (stored zip members with sizes in their local
  headers).
