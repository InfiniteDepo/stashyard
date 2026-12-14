---
title: "CRAN: private R package repository and mirror"
description: "A private CRAN repository and CRAN mirror cache with Stashyard: install.packages, pak, renv and remotes read it like any CRAN mirror, with OSV checks."
---
# R packages (CRAN)

A CRAN repository is laid out as CRAN and its mirrors are, so `install.packages`, `available.packages`,
`update.packages` and the tools built on them (pak, renv, remotes) read it like any CRAN mirror. It is tested with
R 4.6.

Each repository is at `/cran/<repository>`. Point R at it in `~/.Rprofile` (or `Rprofile.site`); R takes
credentials from the URL:

```r
options(repos = c(stashyard = "https://$USER:$API_KEY@registry.example.org/cran/crans"))
install.packages("mypackage")
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, download and delete of source packages and Windows and macOS binaries. A version is immutable unless `local.allowOverwrite` is `true`: uploading a different file for the same version is refused with `409`, while the same file again succeeds. `local.maxUploadSize` caps a package. |
| remote | A cache of a CRAN mirror (or any repository laid out as CRAN is, such as r-universe). Indexes are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; a package the upstream's index lists is fetched once, checked against the index's MD5 and kept; an older version (fetched from the upstream's `Archive/`, which no index lists) is kept for the metadata TTL only, then fetched again. |
| virtual | Merges the members' indexes, listing each package's highest version. A package that a local member hosts is served from local members only (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"cran-local","format":"cran","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"cran-remote","format":"cran","kind":"remote",
  "remote":{"url":"https://cloud.r-project.org"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"crans","format":"cran","kind":"virtual",
  "virtual":{"members":["cran-local","cran-remote"],"defaultDeploy":"cran-local"}}'
```

`remote.include` and `remote.exclude` match `<package>/` (`ggplot2/`, `Bio*/`).

## Directories

| Directory | Packages |
| --- | --- |
| `src/contrib` | source packages, `<pkg>_<version>.tar.gz`; also served at `src/contrib/Archive/<pkg>/`, where CRAN keeps older versions |
| `bin/windows/contrib/<r>` | Windows binaries for R `<r>` (such as `4.6`), `<pkg>_<version>.zip` |
| `bin/macosx/<flavor>/contrib/<r>` | macOS binaries (`<flavor>` such as `big-sur-arm64`; without it for older R), `<pkg>_<version>.tgz` |

Each directory's index is at `PACKAGES` and `PACKAGES.gz`, built from the packages' DESCRIPTION files: it lists
each package's highest version, with R's index fields and the file's MD5. `PACKAGES.rds` is not served; R then reads
`PACKAGES.gz`. Every version stays downloadable by its file name and under `Archive/`, so renv restores older
versions; a remote fetches a version the upstream has moved to its `Archive/` from there. `src/contrib/Meta/archive.rds`
is not served, so `remotes::install_version` cannot list older versions.

## Upload

There is no R command for uploading to a repository; upload a package built with `R CMD build` (or a binary built
with `R CMD INSTALL --build`) with an HTTP `PUT` to its path:

```sh
R CMD build mypackage
curl -f -u "$USER:$API_KEY" -T mypackage_1.0.0.tar.gz \
  https://registry.example.org/cran/crans/src/contrib/mypackage_1.0.0.tar.gz
curl -f -u "$USER:$API_KEY" -T mypackage_1.0.0.zip \
  https://registry.example.org/cran/crans/bin/windows/contrib/4.6/mypackage_1.0.0.zip
```

The package's `<pkg>/DESCRIPTION` must give the package and version its file name does. A binary's must say when it
was built (the `Built` field `R CMD INSTALL --build` writes), a source package's must not. To remove a version:

```sh
curl -u "$USER:$API_KEY" -X DELETE https://registry.example.org/cran/crans/src/contrib/mypackage_1.0.0.tar.gz
```

## Mixing local and remote packages

When a virtual repository has a local member that hosts a package (any version, in any directory), the remote
members' versions of that package are left out of its indexes, and their files are not fetched. This holds whatever
the caller may read, and through nested virtual repositories. It stops an upstream from serving a newer version in
the place of a private package (dependency confusion).

## Storage layout

```
src/contrib/<pkg>_<version>.tar.gz                 a source package (uploaded, or a remote's cached copy)
bin/windows/contrib/<r>/<pkg>_<version>.zip        a Windows binary
bin/macosx/<flavor>/contrib/<r>/<pkg>_<version>.tgz  a macOS binary
_cran/<directory>/PACKAGES.gz                      a remote's cached index
```

A package's package URL is `pkg:cran/<pkg>@<version>`, which the vulnerability gate checks against OSV's CRAN
advisories. Cleanup rules never delete a remote's cached indexes, and `keepLatest` keeps a package's newest versions
in R's version order in each directory (a newer binary for one R version leaves another's alone).

## Compatibility notes

- Entries of an upstream index that live in a subdirectory (a `Path` field) are left out.
- Posit Package Manager's Linux binaries (served by user agent under `__linux__/`) are not cached; a remote of it
  serves its source packages.
