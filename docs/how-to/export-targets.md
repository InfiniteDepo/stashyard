---
title: "Export uploads to Azure Blob or S3"
description: "Copy every file uploaded to a Stashyard generic repository to Azure Blob containers or S3 buckets, verified, through an outbox with retries and status per file."
---
# Export uploads to Azure Blob or S3

A generic local repository can copy every file uploaded to it to an Azure Blob container or an S3 bucket (or
several), under the same path. Use it to publish release files to a CDN origin or a public bucket, or to keep an
off-site copy. The reference is [Export targets](../configuration.md#export-targets); this page walks through a
setup.

## 1. Give Stashyard access to the destination

**Azure Blob.** The simplest is the nodes' own identity: with workload identity on AKS or a managed identity on a
VM, give it the *Storage Blob Data Contributor* role on the container (or *Storage Blob Data Owner* if `deletes` is
on and your policy separates deletes). Otherwise create a SAS token for the container with read, create, write
and (for `deletes`) delete permissions, or use a storage account key.

**S3.** The nodes' AWS identity (IRSA on EKS, an instance role, or the `AWS_*` environment variables) needs
`s3:PutObject`, `s3:AbortMultipartUpload` and, for `deletes`, `s3:DeleteObject` on `arn:aws:s3:::<bucket>/<prefix>*`.
Name a role in `roleARN` to have Stashyard assume it with STS, or give static keys. S3-compatible stores (MinIO,
Garage, Ceph RGW) work with `endpoint` and keys; they must support `x-amz-checksum-sha256`.

## 2. Add the target to the repository

With the API (secrets are accepted here and never returned):

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT https://registry.example.org/api/v1/repositories/releases -d '{
  "format": "generic", "kind": "local", "local": {"allowOverwrite": true, "exportTargets": [
    {"name": "azure-archive", "type": "azure", "account": "exampleaccount", "container": "releases",
     "prefix": "stashyard/"},
    {"name": "s3-mirror", "type": "s3", "bucket": "example-releases", "region": "eu-west-1", "deletes": true,
     "credentials": {"accessKeyID": "AKIAEXAMPLE", "secretAccessKey": "example-secret"}}
  ]}}'
```

Or in the portal: **Repositories**, the repository, **Edit**, **Export targets**. With configuration as code, list
the targets without secrets, and set the secrets once through the API or the portal: a document applied without
a secret keeps the stored one.

## 3. Upload and check

```sh
curl -H "Authorization: Bearer $TOKEN" -T app-1.2.0.tar.gz \
  https://registry.example.org/generic/releases/app/1.2.0/app-1.2.0.tar.gz
```

The file appears at `stashyard/app/1.2.0/app-1.2.0.tar.gz` in the container and at `app/1.2.0/app-1.2.0.tar.gz` in
the bucket, usually within seconds. Its metadata `sha256` holds its sha256, which you can check against the file:

```sh
az storage blob show --account-name exampleaccount -c releases -n stashyard/app/1.2.0/app-1.2.0.tar.gz \
  --query metadata.sha256 --auth-mode login
aws s3api head-object --bucket example-releases --key app/1.2.0/app-1.2.0.tar.gz --query Metadata.sha256
```

Overwriting a file in Stashyard overwrites the copies; deleting it deletes the copy at targets with `deletes: true`
only.

## 4. Watch and retry

The repository page in the portal shows how many exports are pending and failed, and the last error, to users
who may manage the repository; **Retry failed exports** queues the failed ones again. The same through the API:

```sh
curl -H "Authorization: Bearer $TOKEN" https://registry.example.org/api/v1/repositories/releases/exports
curl -H "Authorization: Bearer $TOKEN" -X POST https://registry.example.org/api/v1/repositories/releases/exports/retry
```

Retries are audited (`export.retry`). A target that is down is retried with growing delays (5s, 10s, ... up to an
hour, with jitter); refused credentials or a missing bucket or container fail the export at once, with the
service's error code in `lastError` (for example `SignatureDoesNotMatch`, `AccessDenied`, `NoSuchBucket`,
`403 Forbidden: AuthorizationPermissionMismatch`, `ContainerNotFound`). Fix the target, then retry.

For alerts, `stashyard_export_queue_depth{state="failed"}` counts failed exports, `stashyard_export_lag_seconds`
is the age of the oldest pending one and `stashyard_exports_total{result}` counts attempts per node
([Observability](../observability.md#exports)).

## Good to know

- Exports run on every node (`exports.workers`, 2 by default). Delivery is at least once and idempotent by path
  and digest: normally each change is written once, however many nodes there are; a node that dies mid-copy hands
  it over to another after `exports.lease`, which writes the same content to the same key again.
- Files are streamed in 8 MiB parts (larger for very large files) and verified twice: the service checks a checksum of every part, and the whole
  file must match its sha256 before the object is completed. A copy is never half-written.
- Files uploaded before a target was added are not copied. Cleanup is: a file it deletes is deleted at targets
  with `deletes: true`, and a file restored from the trash is copied again.
- Uploading the same file again (the same content, content type, metadata and uploader) changes nothing and queues
  nothing: a client retrying an upload is not exported twice. New content, or the same content with other
  metadata, is an overwrite and is exported again. Changing a target's bucket, container, prefix or credentials
  sends its queued and failed exports to the new destination; renaming a target drops them.
- Retrying a failed export never undoes a newer change: an export whose file has changed since is skipped.
