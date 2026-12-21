---
title: "Generic files: private file repository and proxy"
description: "Store any file in Stashyard generic repositories: build outputs, installers and archives over plain HTTP PUT and GET, proxied URLs, and package URL scanning."
---
# Generic files

Any file at any path. Use it for build outputs, installers, archives and anything without a dedicated format.

| Kind | Behaviour |
| --- | --- |
| local | Upload with `PUT`, download with `GET`, delete with `DELETE`. |
| remote | `GET` fetches from the upstream on first request, verifies and stores it, then serves it from cache. |
| virtual | `GET` searches the members in order; a path that a local member hosts is served from local members only (see below). `PUT` goes to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # the bootstrap token, until users and API keys exist
curl -H "Authorization: Bearer $TOKEN" -X POST http://localhost:8080/api/v1/repositories \
  -d '{"name":"files-local","format":"generic","kind":"local"}'

curl -H "Authorization: Bearer $TOKEN" -X POST http://localhost:8080/api/v1/repositories \
  -d '{"name":"files-remote","format":"generic","kind":"remote",
       "remote":{"url":"https://downloads.example.org","exclude":["**/*.exe"]}}'

curl -H "Authorization: Bearer $TOKEN" -X POST http://localhost:8080/api/v1/repositories \
  -d '{"name":"files","format":"generic","kind":"virtual",
       "virtual":{"members":["files-local","files-remote"],"defaultDeploy":"files-local"}}'
```

A virtual repository that has both a local and a remote member serves a path that a local member hosts from local
members only, whatever the member order and whatever the caller may read: if `files-local` holds
`app/1.0/app-1.0.tar.gz`, the file at that path upstream is not served by `files`. Paths no local member holds come
from the remotes as usual.

## Upload and download

```sh
# Upload, with optional verification of the content's sha256:
curl -u admin:$TOKEN -T app-1.0.tar.gz \
  -H "X-Checksum-Sha256: $(sha256sum app-1.0.tar.gz | cut -d' ' -f1)" \
  http://localhost:8080/generic/files/app/1.0/app-1.0.tar.gz

# Download (resumable: Range requests are supported):
curl -fLO http://localhost:8080/generic/files/app/1.0/app-1.0.tar.gz

# List:
curl "http://localhost:8080/api/v1/repositories/files-local/artifacts?prefix=app/"
```

To have downloads checked by the [vulnerability gate](../vulnerabilities.md), give the file's package coordinates
with the upload: `X-Stashyard-Package` (a package URL with a version, such as `pkg:npm/lodash@4.17.20`), and
optionally `X-Stashyard-Package-Licenses` (comma-separated SPDX ids) and `X-Stashyard-Package-Published` (RFC 3339
time, for the minimum-age rule). A package URL the gate cannot check (an unsupported type, or a distribution
package without its `distro` qualifier) is refused with `400`.

An upload may also send `X-Checksum-Sha1` and `X-Checksum-Md5`; every checksum sent is compared with the content,
and a mismatch discards the upload with `400`.

Downloads carry `ETag` (the sha256 digest) and `X-Checksum-Sha256` headers. Every stored file is verified by sha256
on the way in, and full downloads are verified again as they stream.

Files are served from the portal's origin, so a browser must never run them there. Every package endpoint sends
`X-Content-Type-Options: nosniff`, and downloads send `Content-Security-Policy: sandbox`. A file is served with
its upload's `Content-Type` only if that is a type browsers do not render as a page (archives, JSON, XML, plain
text, PNG, JPEG, GIF, and vendor types such as OCI manifests); anything else, such as `text/html` or
`image/svg+xml`, is served as `application/octet-stream` with `Content-Disposition: attachment`.

## Repository settings

- `local.allowOverwrite` (default `false`): allow an upload to replace an existing path.
- `local.overwriteRules`: ordered `{pattern, allow}` rules that decide per path before `allowOverwrite`, e.g.
  `[{"pattern":"nightly/**","allow":true}]`; the first match wins. See
  [Overwrite and immutability rules](../how-to/overwrite-rules.md).
- `local.maxUploadSize`: maximum upload size in bytes.
- `local.exportTargets`: copy every uploaded file to Azure Blob containers or S3 buckets; see
  [Export uploads to Azure Blob or S3](../how-to/export-targets.md).
- `remote.url`: upstream base URL; the artifact path is appended.
- `remote.username` / `remote.password`: upstream credentials (basic auth; a password alone is sent as a bearer
  token). The password is stored encrypted and never returned by the API. Requires `secrets.key`.
- `remote.offline`: serve only what is cached.
- `remote.include` / `remote.exclude`: path patterns (`*`, `**`, `?`) limiting what is fetched.
- `remote.timeout`: connect and response-header timeout for this upstream.
