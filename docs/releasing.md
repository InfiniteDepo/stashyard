---
title: "Releases and versions"
description: "Stashyard release versions (calendar versions vYYYY.M.N), what each release ships (binaries, multi-arch image, Helm chart, SBOMs) and how to verify signatures."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Releases and versions

## Versions

Stashyard uses calendar versions: **`vYYYY.M.N`**, the year, the month, and the release's number within that month,
counting from 0. Numbers have no leading zeros, so every version is valid [semver](https://semver.org) and versions
sort by date:

| Release | Tag |
| --- | --- |
| The first release in December 2026 | `v2026.12.0` |
| The next one that month | `v2026.12.1` |
| The first release in January 2027 | `v2027.1.0` |

A pre-release adds a semver suffix, such as `v2026.12.0-rc.1`. `v2026.01.0`, `v2026.12.01`, `v2026.12` and
`2026.12.0` are refused: `scripts/release-version.sh` checks every release tag, both when the release workflow creates
the tag and when a tag is pushed.

`stashyard version` prints the version with its `v`, for example `stashyard v2026.12.0 (commit ...)`.

The Terraform and OpenTofu provider (`terraform/provider`) has its own semver tags, **`provider/vX.Y.Z`** such as
`provider/v0.1.0`, and its own workflow (`.github/workflows/provider-release.yml`); see
[Terraform and OpenTofu provider](terraform-provider.md). Server releases ignore those tags: the changelog skips them
(`git.ignore_tags` in `.goreleaser.yaml`), and a provider release is never marked as the repository's latest release.

## What a release publishes

Each release on GitHub Releases has:

- **Binaries** for Linux, macOS and Windows on amd64 and arm64, with the web portal built in:
  `stashyard_2026.12.0_linux_amd64.tar.gz` and so on, each with an SPDX SBOM.
- **The Helm chart**, `stashyard-2026.12.0.tgz`: its `version` and `appVersion` are both the release's version
  (`2026.12.0`), so its default image is the image of that release.
- `checksums.txt`, listing the SHA-256 of every archive, SBOM and the chart, signed with cosign keyless.

The multi-arch container image (linux/amd64 and linux/arm64) goes to `ghcr.io/infinitedepo/stashyard` with the tags:

| Tag | Moves? | Notes |
| --- | --- | --- |
| `v2026.12.0` | no | the git tag |
| `2026.12.0` | no | the same image: the Helm chart's `appVersion`, which the chart uses as the image tag |
| `2026.12` | yes | the month's latest patch release; not set by pre-releases |
| `latest` | yes | the latest release; not set by pre-releases |

[SECURITY.md](https://github.com/infinitedepo/stashyard/blob/main/SECURITY.md#verifying-releases) shows how to
verify the signatures and the SLSA build provenance.

## Installing a release

Install a release from its binaries ([on a VM](install/vm.md)), its container image, or its Helm chart
([on Kubernetes](install/kubernetes-aks.md)):

```sh
helm install stashyard \
  https://github.com/infinitedepo/stashyard/releases/download/v2026.12.0/stashyard-2026.12.0.tgz \
  -f values.yaml
```

`go install github.com/infinitedepo/stashyard/cmd/stashyard@v2026.12.0` does **not** work. Go requires a module
whose major version is 2 or more to have that major version in its module path (`.../v2026`); the module path is
`github.com/infinitedepo/stashyard`, so the go command refuses the `v2026` tags and `@latest` never resolves to a
release. A `go install` build would also lack the web portal, which is built from `web/` and embedded by the release.
Use the binaries, the image or the chart, or build from a checkout with `make build`.

## Cutting a release

A merge to `main` is released once CI on `main` passes for it. The release workflow
(`.github/workflows/release.yml`) runs when the CI workflow completes for a push to `main`; if CI failed, nothing is
released, and if a re-run of the failed jobs then succeeds, the commit is released. It takes the next version of the
current month (UTC): the highest `vYYYY.M.N` tag of the month plus one, or `.0` for the month's first release, checks
it with `scripts/release-version.sh`, tags the commit CI ran on and builds and publishes everything with GoReleaser
(`.goreleaser.yaml`) in the same run. Each release publishes the image tags `vYYYY.M.N`, `YYYY.M.N`, `YYYY.M` and
`latest` (see [What a release publishes](#what-a-release-publishes)).

- A commit is not released if, since the latest release, only documentation (`docs/**`, Markdown files) or the
  Terraform provider (`terraform/provider/**`, released separately as `provider/vX.Y.Z`) changed.
- A commit that the latest release already contains is not released: when CI for an older commit passes after a newer
  commit was released (for example after a re-run), the older one is skipped.
- Releases run one at a time, so two merges never take the same number. If several merges pass CI while a release is
  running, only the newest waits: it releases the latest of them, which contains the others.
- Re-running a release run for a commit that it already tagged releases that tag again rather than taking a new
  number. A later CI run for a commit that is already tagged (a re-run of an old CI run, or a commit released by hand
  while its CI was running) releases nothing.
- A waiting release can be replaced by another one: each queue holds one waiting run. The next merge then releases
  everything since the latest release.
- After CI, the cosign certificate and the build provenance record the tip of `main` at the time CI finished, which
  can differ from the released commit. The released commit is the one the tag points to.

A release can also be cut by hand, for example a pre-release or a commit that was not released:

- run the **Release** workflow by hand on `main` (Actions, Release, Run workflow) with the version, such as
  `v2026.12.0-rc.1`, and optionally the commit on `main` to release (default: the head of `main`). The workflow checks
  the version, creates the tag and builds it; or
- push a tag `vYYYY.M.N` on a commit on `main`.

A run started by hand shares its queue with the releases of merges, so while it waits, the next merge's release can
replace it; if that happens, start it again. A release by hand or by a pushed tag does not wait for CI: check that CI
passed on the commit first.

By hand, pick the next unused version of the current month.

In the repository, `deploy/helm/stashyard/Chart.yaml` keeps `version` and `appVersion` at `0.1.0`: the release sets
both (`helm package --version 2026.12.0 --app-version 2026.12.0`), so there is no version bump to commit. CI checks
that a chart packaged that way pulls an image tag the release publishes (`scripts/check-helm-release.sh`).

To dry-run a release without publishing or signing (needs GoReleaser, Node.js and helm):

```sh
make release-snapshot   # into dist/; the chart is packaged into .chart-dist/
```
