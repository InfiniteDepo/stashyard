---
title: "Docker registry and Docker Hub proxy cache"
description: "A private Docker and OCI registry and Docker Hub pull-through cache with Stashyard: OCI distribution v1.1, referrers, multi-arch images and Trivy image scans."
---
# Docker and OCI images

A container registry implementing the [OCI Distribution Specification](https://github.com/opencontainers/distribution-spec)
v1.1: pull, push, chunked and resumable uploads, cross-repository blob mounts, the referrers API (signatures,
SBOMs, attestations), multi-architecture images (indexes) and tag listing. It passes the distribution-spec
conformance suite (pull, push, content discovery and content management) and is tested with the Docker CLI, Podman,
ORAS (artifacts and referrers) and Helm (OCI charts); other OCI clients such as containerd, skopeo, crane and cosign
use the same API.

The registry API is at `/v2/` on the server's root. Image names start with the repository name:
`registry.example.org/containers/team/app:1.0` is image `team/app`, tag `1.0`, in repository `containers`.

| Kind | Behaviour |
| --- | --- |
| local | Push and pull. By default (`local.allowOverwrite` is `false`) a tag, once pushed, always names the same manifest: pushing it again with the same manifest succeeds, and pushing a different one is refused with `409 DENIED`. Set `local.allowOverwrite` to `true` to let tags move, or add `local.overwriteRules` to decide per tag: rules see each tag as `<image>/<tag>`, so `{"pattern":"**/latest","allow":true}` lets `latest` move while `{"pattern":"**/v*","allow":false}` keeps release tags immutable ([Overwrite and immutability rules](../how-to/overwrite-rules.md)). |
| remote | Pull through a cache of an upstream registry. Manifests by digest and layers are fetched once; tags are re-checked after `remote.metadataTTL` (default 10 minutes) with a `HEAD`, and served from cache if the upstream is down. |
| virtual | Pull searches the members in order; tag lists are the union. An image that a local member hosts is served from local members only (see below). Push goes to the default deploy target; layers and manifests the client found in another member (so did not upload) are linked into the target from there. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"containers","format":"docker","kind":"local"}'

# Docker Hub: official images work by their short name (alpine is library/alpine upstream).
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"hub","format":"docker","kind":"remote",
  "remote":{"url":"https://registry-1.docker.io","username":"example-user","password":"<access token>"}}'

curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"mcr","format":"docker","kind":"remote",
  "remote":{"url":"https://mcr.microsoft.com"}}'

# quay.io: public images anonymously; add a robot account's username and token for private ones.
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"quay","format":"docker","kind":"remote",
  "remote":{"url":"https://quay.io"}}'

curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"images","format":"docker","kind":"virtual",
  "virtual":{"members":["containers","hub","mcr","quay"],"defaultDeploy":"containers"}}'
```

quay.io redirects layer downloads to its CDN (`cdn01.quay.io` and others); the remote follows, since those hosts
are public addresses, and nothing needs adding to `remote.fileHosts`.

Remote upstreams authenticate with the registry token flow (`WWW-Authenticate: Bearer realm=...`), using
`remote.username` and `remote.password` when set, or with HTTP basic auth. This covers Docker Hub, the GitHub
container registry (`https://ghcr.io`, a personal access token as password), Quay (`https://quay.io`, a robot
account), Microsoft Container Registry and Azure Container Registry with an admin user or a service principal's
client id and secret as username and password. `remote.include` and `remote.exclude` match the paths
an image is stored under (see [How images are stored](#how-images-are-stored)), so write image names as folders: `library/**`, or
`library/nginx/**` for one image (`library/nginx` alone matches nothing). They apply to tag lists too: an image whose
`<image>/_tags` folder is ruled out is not asked of the upstream, and tags ruled out are left out of the list. The credentials go only to a token service on the upstream's host, on a host in
`remote.fileHosts`, or to the known token services of Docker Hub (`auth.docker.io`) and GitLab (`gitlab.com` for
`registry.gitlab.com`); a token service elsewhere is asked anonymously, and only if it, and every host it redirects
to, is a public address (not loopback, private, link-local, shared or NAT64).

### Amazon ECR and Azure Container Registry

`remote.cloudAuth` gets registry credentials from a cloud identity and renews them before they expire, so no
long-lived registry password is stored.

**Amazon ECR.** Stashyard asks ECR for an authorization token (`GetAuthorizationToken`, valid for 12 hours) and
renews it half an hour before it expires. `remote.username` and `remote.password` are an IAM access key ID and
secret access key; leave them empty to use the AWS default chain (environment variables, IRSA or EKS Pod Identity
on Kubernetes, an EC2 instance role). With `roleARN`, that identity first assumes the role through STS (with
`externalID` if the role's trust policy needs one). The identity needs `ecr:GetAuthorizationToken`,
`ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer`.

```sh
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"ecr","format":"docker","kind":"remote",
  "remote":{"url":"https://123456789012.dkr.ecr.eu-west-1.amazonaws.com",
  "cloudAuth":{"type":"ecr","roleARN":"arn:aws:iam::123456789012:role/registry-pull"}}}'
```

The region comes from the registry host unless `cloudAuth.region` sets it. `AWS_ENDPOINT_URL_ECR` and
`AWS_ENDPOINT_URL_STS` point the API calls at VPC endpoints.

**Azure Container Registry.** Stashyard gets a Microsoft Entra ID access token for ACR and exchanges it at the
registry (`/oauth2/exchange`) for an ACR refresh token, which it renews before it expires (3 hours).
`remote.username` and `remote.password` are a service principal's client ID and secret, with `cloudAuth.tenantID`;
leave them empty for workload identity on Kubernetes (the `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and
`AZURE_FEDERATED_TOKEN_FILE` the workload identity webhook sets; see the Helm chart's `workloadIdentity.azure`), or
else a managed identity. The identity needs the `AcrPull` role on the registry.

```sh
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"acr","format":"docker","kind":"remote",
  "remote":{"url":"https://example.azurecr.io","cloudAuth":{"type":"acr"}}}'
```

An ACR admin user still works without `cloudAuth`, as a plain username and password. `AZURE_AUTHORITY_HOST` selects
a sovereign cloud's Entra ID.

### Tested upstreams

The live upstream tests (`test/live`, run on every pull request) pull real images through a remote and a virtual
repository, then again with the upstream cut off, from Microsoft Container Registry (`https://mcr.microsoft.com`,
no authentication), Amazon ECR Public (`https://public.ecr.aws`, an anonymous token; layers come from CloudFront)
and the GitHub container registry (an anonymous token); Docker Hub runs in the nightly job only, for its rate
limits. Private ACR and ECR registries through `cloudAuth` are covered by hermetic tests against fake ECR and ACR
services only: live tests with private-registry credentials are not run yet.

## Locally hosted images in a virtual repository

A virtual repository that has both a local and a remote member serves an image that a local member hosts (has a tag
or manifest of) from local members only, whatever the member order and whatever the caller may read: if `containers`
holds `team/app`, the upstream's `team/app` is neither pulled nor listed through the virtual repository, at any tag,
and neither are its blobs or referrers. Images no local member hosts come from the remotes as usual.

## Use it

```sh
docker login registry.example.org          # your username and an API key (or password)
docker pull registry.example.org/hub/alpine:3
docker tag app:1.0 registry.example.org/containers/team/app:1.0
docker push registry.example.org/containers/team/app:1.0

helm registry login registry.example.org
helm push mychart-0.1.0.tgz oci://registry.example.org/containers/charts
helm pull oci://registry.example.org/containers/charts/mychart --version 0.1.0
```

Anonymous pulls work on repositories with `anonymousRead`, without `docker login`. As registries do, `GET /v2/`
answers anonymous clients with a Bearer challenge naming the registry's token service, `GET /v2/token`. The service
gives anonymous clients a token that pulls what anonymous users may, and clients that send credentials a token
that acts as them. A token is the credentials encrypted with a key derived from the server's secrets key
(`STASHYARD_SECRETS_KEY`), valid for an hour on every node; nothing is stored. The token service's address is on the
public URL (`server.publicURL`), so set it to the HTTPS address clients use. Without a secrets key the registry asks for HTTP basic auth instead,
and only logged-in clients can pull. The portal's **Set me up** tab shows these commands for each repository.

Without TLS, Docker accepts only `localhost`; for any other plain-HTTP address add it to `insecure-registries` in
the Docker daemon's `daemon.json`. Run production registries behind HTTPS.

## How images are stored

Each image is a folder in the repository:

| Path | What |
| --- | --- |
| `<image>/_manifests/<digest>` | every manifest and index pushed or fetched |
| `<image>/_tags/<tag>` | a tag: the same content as the manifest it points at |
| `<image>/_blobs/<digest>` | layers and configs |

Content is stored once (by digest) however many images and repositories share it. A manifest is accepted only
when every blob and child manifest it references is already in the image, so a pull never finds a part missing;
mount layers from another image with `POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<other>` instead of
uploading them again. Chunked uploads keep each chunk in the shared store and their progress in PostgreSQL, so the
next chunk can land on any node.

The portal's browser and search show images and their `_tags`; manifests and layers stay out of the listings.
Permission targets see these paths, and each request is checked on the path it names: `team/**` grants an image
folder and everything below it. Requests by tag check `_tags/<tag>`, by digest `_manifests/<digest>`, and layers
`_blobs/<digest>`, so a grant can narrow tags: `team/app/_tags/dev-*` with `team/app/_blobs/**` lets a user push and
pull the `dev-*` tags but no others (pulling an image also reads its layers, so they need `_blobs` access too).
Deleting a manifest by digest also deletes its tags, and needs delete permission on each of them; deleting a tag
deletes only the tag.

Manifests must be one of the OCI image manifest and index or Docker v2 manifest and manifest list types; Docker's
older schema 1 manifests are refused.

## Vulnerability scans

Every single-platform image is scanned with [Trivy](https://trivy.dev) before its manifest is first served
(multi-architecture indexes are not scanned themselves; each platform is, when a client pulls it). OCI artifacts
that are not images, such as Helm charts and signatures, are not scanned; every other config type is. Foreign
layers (Windows base layers that registries do not hold) are left out of the scan. The result is
checked against the repository's [vulnerability policy](../vulnerabilities.md#container-images) like any package:
a blocked image fails `docker pull` with the findings and the link to request an exception, such as

```text
Error response from daemon: error from registry: containers/team/app:1.0 is blocked by the vulnerability policy of
repository containers: CVE-2019-14697 (critical, fixed in musl 1.1.22-r3); ...
```

A `HEAD` of a blocked manifest still answers `200`, with the `X-Stashyard-Blocked: vulnerability-policy` header:
a `HEAD` response has no body to carry the message, and clients that resolve tags with `HEAD` (containerd, and
Docker with the containerd image store) then `GET` the manifest by digest, which is refused with the message
(naming the image by digest, `containers/team/app@sha256:...`).

## Cleanup

[Cleanup rules](../cleanup.md#container-images) apply to tags, with image names as folders; manifests and layers go
with the last tag that used them.
