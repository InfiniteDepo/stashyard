---
title: "Helm charts: private chart repository and proxy"
description: "Host and proxy classic Helm chart repositories with Stashyard: index.yaml, chart uploads via the ChartMuseum API and helm cm-push, and OCI charts too."
---
# Helm charts (classic chart repositories)

A classic Helm chart repository: helm reads its `index.yaml` and downloads chart archives; charts are uploaded
with the [ChartMuseum](https://chartmuseum.com/docs/#helm-chart-repository) API, which `helm cm-push` and CI
pipelines speak. It is tested with Helm 3. Charts stored as OCI artifacts use [Docker/OCI](docker.md)
repositories instead.

Each repository is a chart repository at `/helm/<repository>/`: `helm repo add stashyard
https://registry.example.org/helm/charts` adds it.

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download. A version is immutable unless `local.allowOverwrite` is `true`: uploading a different chart with the same name and version is refused with `409`, while the same chart again succeeds, so a retried upload works. `local.maxUploadSize` caps a chart. |
| remote | Downloads through a cache of an upstream chart repository. Its `index.yaml` is cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; charts are fetched once, checked against the digest the index lists, and kept. |
| virtual | The index merges the members' charts. A chart that a local member hosts is served from local members only; remote members' versions of the same name are left out (see below). Any other chart's versions come from the members that have it, the first member to list a version serving it. Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"helm-local","format":"helm","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"jetstack","format":"helm","kind":"remote",
  "remote":{"url":"https://charts.jetstack.io"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"charts","format":"helm","kind":"virtual",
  "virtual":{"members":["helm-local","jetstack"],"defaultDeploy":"helm-local"}}'
```

A remote's URL is the upstream repository's (where its `index.yaml` is). A private repository authenticates with
`remote.username` and `remote.password` (HTTP basic auth). `remote.include` and `remote.exclude` match chart
folders (`example-*/**`).

Upstream indexes may list charts on other hosts (GitHub releases, a CDN). A chart is fetched from the upstream's
own host, or from a host listed in `remote.fileHosts`; from another host it needs a `digest` in the index, gets
none of the remote's credentials, and is never fetched over plain http from an https upstream.

## Use it

```sh
helm repo add stashyard https://registry.example.org/helm/charts --username "$USER" --password "$API_KEY"
helm repo update
helm install my-release stashyard/my-chart
helm package ./my-chart
curl -f -u "$USER:$API_KEY" --data-binary @my-chart-1.0.0.tgz https://registry.example.org/helm/charts/api/charts
curl -f -u "$USER:$API_KEY" -X DELETE https://registry.example.org/helm/charts/api/charts/my-chart/1.0.0
```

Chart dependencies can name the repository by its alias (`repository: "@stashyard"`), so `helm dependency update`
fetches them through Stashyard with the credentials `helm repo add` stored.

An upload is the chart archive as the request body, or a form with a `chart` file and an optional `prov`
(provenance) file. It needs the deploy permission on the chart's folder (`my-chart/`) in the repository uploaded
to and in the virtual repository's deploy target, and is refused with `401` before the chart is read when the
caller is anonymous; deleting needs delete. An uploaded chart must be a gzipped tarball whose files are all in a
folder named after the chart, with a `Chart.yaml` giving a semantic version (an optional leading `v` is kept).

## Dependency confusion

A virtual repository that has both a local and a remote member serves a locally hosted chart from local members
only: if `helm-local` hosts `my-chart`, a `my-chart` in the upstream repository, at any version, is not offered by
`charts`. This holds whatever the caller may read.

## Repository layout

| Path | Contents |
| --- | --- |
| `<name>/<name>-<version>.tgz` | A chart version, with its index entry (Chart.yaml, digest, created) as metadata |
| `<name>/<name>-<version>.tgz.prov` | Its provenance file |
| `_helm/index.yaml` | A remote's cached upstream index |

The `_helm` folder is hidden in listings and never removed by cleanup rules. A chart and its provenance file are
one unit: an upload writes the provenance file first and the chart last (versions are listed by their chart), and
cleanup keeps a selected provenance file while its chart stays, deletes it after a selected chart, and keeps the
chart while its provenance file is on legal hold. Charts carry a package URL (`pkg:generic/helm/<name>@<version>`,
as the purl specification has no Helm type) for cleanup by version; the vulnerability gate has no advisories for
charts.

## Compatibility notes

- `index.yaml` is generated per request from the stored charts' metadata and the remotes' upstream indexes, so it
  costs time and memory proportional to their size. Parsed upstream indexes are kept in memory (the last eight, by
  digest, each parsed once however many requests miss at the same time). Revalidations with an unchanged index are
  answered `304`.
- Entries' URLs are relative and name the chart's folder (`charts/<name>/<name>-<version>.tgz`), so the index works
  behind any base URL and a URL names exactly one chart. The flat form `charts/<name>-<version>.tgz` other tools
  use is served too, but only when it names one chart: `a-1.0.0-b-2.0.0.tgz` is chart `a` at `1.0.0-b-2.0.0` or
  chart `a-1.0.0-b` at `2.0.0`, and is `404` while both exist.
- A published version's provenance file is as immutable as its chart: an upload with another signature is `409`
  unless the repository allows overwrites. An overwrite without a provenance file removes the old one.
- Charts larger than 100 MiB unpacked are refused, as Helm refuses them.
- Upstream entries are kept as the upstream wrote them, except their URLs; versions that are not semantic versions,
  and entries listed under another chart's name, are left out.
- ChartMuseum's listing API (`GET /api/charts`) and `?force` are not served.
