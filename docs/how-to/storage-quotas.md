# Storage usage and quotas

Every repository's storage usage is kept as it changes, and a local repository can have soft and hard limits on
it. The settings are described in [Storage quotas](../configuration.md#storage-quotas); this page explains what is
counted and how to set limits and watch them.

## What a repository's usage counts

`GET /api/v1/repositories/<name>/usage` (anyone who may read the repository), `stashyard admin repos usage <name>`,
the system storage report (`GET /api/v1/system/storage`, `stashyard admin repos usage` for every repository) and
the `stashyard_repository_*` metrics all report the same numbers:

| Field | Meaning |
|-------|---------|
| `artifacts` | files in the repository, including files the server writes itself (indexes, tags, metadata) |
| `bytes` | the logical size: every artifact at its full size |
| `trashItems`, `trashBytes` | soft-deleted artifacts in the repository's trash, until they are restored or purged |
| `quota` | the limits, if any |
| `softExceeded` | over a soft limit |
| `hardReached` | at or over a hard limit: the next upload that adds anything is refused |

Stashyard stores identical content once (content-addressed blobs), however many artifacts or repositories hold it.
Usage does not try to split shared content between them:

- **Shared blobs count in full in every repository that holds them**, and in every path of one repository (a
  Docker layer pushed to two images, a file copied to another repository). A repository's usage is what it would
  take on its own; it does not change when another repository adds or drops the same content, and deleting an
  artifact always lowers it by the artifact's size. The sum over repositories can therefore exceed what the
  object store holds: `stashyard_storage_stored_bytes` counts each blob once.
- **The trash is counted apart** (`trashBytes`) and not toward the quota. Its blobs stay stored until the trash
  entry is purged, so a cleanup run frees quota at once and object storage when the trash expires.
- **Virtual repository releases** pin artifacts where they live: they count in the member repository that holds
  them, not in the virtual repository, which stores nothing.
- Docker tags and manifests are artifacts too, each counted at the manifest's size.

The numbers come from counters updated in the transaction of every change (upload, overwrite, delete, cleanup,
trash restore and purge), so reading them never scans a repository, and an upload costs one row update.

## Set limits

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT https://registry.example.org/api/v1/repositories/team-files -d '{
  "format": "generic", "kind": "local",
  "local": {"allowOverwrite": true, "quota": {"softBytes": 80000000000, "hardBytes": 100000000000}}}'
```

or `stashyard admin repos update team-files -f quota.yaml` with `local: {quota: {...}}`, the portal's repository
form, or [configuration as code](../config-as-code.md). Limits can be lowered below the current usage: nothing is
deleted, uploads are refused until enough is freed.

**Soft limits** warn. An upload that leaves the repository over one is stored, and:

- the response carries `X-Stashyard-Quota-Warning` with the usage and the limit;
- `stashyard_quota_warnings_total{repository}` counts it;
- the first such upload after the repository was under the limit is logged as a warning and recorded in the audit
  log as `repository.quota.soft`, by the uploading user.

**Hard limits** refuse. An upload that would take the repository over one is rejected and nothing of it is kept.
Every format answers with **413 Payload Too Large** and a message naming the limit; Docker and OCI clients get the
registry error code `DENIED` with it. A 4xx status is deliberate: some clients (npm among them) retry 5xx answers,
507 Insufficient Storage included, as if the server were briefly unavailable, while a quota stays exceeded until
someone frees space; and Docker shows a registry's error message only for 4xx answers. `stashyard_quota_refusals_total{repository,limit}` counts refusals.

The hard limit applies to what an upload adds:

- An overwrite counts only the difference in size, and a change that adds no bytes (deleting, overwriting with a
  file no larger) is never refused, even over the limit.
- A trash restore is refused like an upload when it would go over; free space or raise the limit first.
- Files the server writes itself for an upload it accepted (npm dist-tags, Docker tags, repository indexes,
  Git LFS locks) count toward usage but are never refused, so a refused publish cannot leave half a package. They
  can take a repository slightly over its limit; the next upload that adds anything is then refused.

**Several nodes.** The check is exact across the cluster. An upload's change and the check run in one
transaction holding the repository's usage row, so uploads to one repository on any node are checked one after
another against exact totals: two uploads can never both squeeze under the limit. Only the final commit of an
upload is serialized, not the transfer of its content. The one inexact case is a path deleted and uploaded again at the
same moment: that upload can be taken for an overwrite and pass the limit by its own size.

## Watch usage

| Metric | |
|--------|-|
| `stashyard_repository_bytes`, `stashyard_repository_artifacts`, `stashyard_repository_trash_bytes` | usage per repository |
| `stashyard_repository_quota_bytes`, `stashyard_repository_quota_artifacts` | the limits that are set, by `limit` (`soft`, `hard`) |
| `stashyard_quota_warnings_total`, `stashyard_quota_refusals_total` | uploads over a soft limit, and refused by a hard one |

The gauges are read every few minutes on each node (aggregate them with `max`). Example Prometheus alerts:

```yaml
- alert: StashyardRepositoryNearQuota
  expr: max by (repository) (stashyard_repository_bytes)
        / on (repository) max by (repository) (stashyard_repository_quota_bytes{limit="hard"}) > 0.9
  for: 30m
- alert: StashyardQuotaRefusals
  expr: sum by (repository) (increase(stashyard_quota_refusals_total[15m])) > 0
```
