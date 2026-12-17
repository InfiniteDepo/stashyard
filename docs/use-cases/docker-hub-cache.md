---
title: "Docker Hub pull-through rate-limit cache"
description: "Use Stashyard as a self-hosted Docker Hub pull-through cache: pull each image once, serve every later pull from cache and stop hitting Docker Hub rate limits."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Docker Hub rate-limit cache

Stashyard is a free, Apache-2.0, self-hosted artifact repository, and one of its simplest uses is a pull-through
cache in front of Docker Hub. A remote Docker repository fetches each image manifest and layer once and serves every
later pull from its own storage, so CI runners, Kubernetes nodes and laptops behind one address stop counting
against Docker Hub's pull limits, and keep pulling cached images when Docker Hub is down.

As of December 2026, Docker's documentation gives unauthenticated users 100 pulls per six hours per IPv4 address
or IPv6 /64 subnet, and Docker Personal users 200 pulls per six hours
([Docker Hub usage and limits](https://docs.docker.com/docker-hub/usage/)). Many machines behind one NAT address
share the anonymous allowance.

## Create the cache

Declare the repositories in a [configuration as code](../config-as-code.md) file (or create them in the portal or
with the [REST API](../api.md)):

```yaml
repositories:
  - name: hub                      # the Docker Hub cache
    format: docker
    kind: remote
    anonymousRead: true            # optional: pulls without docker login (needs secrets.key and server.publicURL)
    remote:
      url: https://registry-1.docker.io
  - name: containers               # your own images
    format: docker
    kind: local
  - name: images                   # one address for both
    format: docker
    kind: virtual
    virtual: {members: [containers, hub], defaultDeploy: containers}
```

```sh
stashyard apply -f stashyard-config.yaml
```

Pulls that still go to Docker Hub (new images, and tag checks after `remote.metadataTTL`, 10 minutes by default)
count against Stashyard's allowance only. To raise it, give the remote a Docker Hub account and access token.
Keep the token out of the file: set it once through the API, where it is stored encrypted, and later applies keep
it:

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT https://registry.example.org/api/v1/repositories/hub \
  -d '{"name":"hub","format":"docker","kind":"remote","anonymousRead":true,
       "remote":{"url":"https://registry-1.docker.io","username":"example-user","password":"<access token>"}}'
```

## Pull through it

Image names start with the repository name. Official images work by their short name:

```sh
docker pull registry.example.org/hub/alpine:3             # library/alpine on Docker Hub
docker pull registry.example.org/hub/example-org/tool:1.0 # example-org/tool on Docker Hub
docker push registry.example.org/images/team/app:1.0      # your own images go to the local member
docker pull registry.example.org/images/team/app:1.0      # the virtual repository searches containers, then hub
```

In Kubernetes, use the same names in pod specs (with an `imagePullSecrets` entry holding an API key, unless the
repository has `anonymousRead`):

```yaml
containers:
  - name: web
    image: registry.example.org/hub/nginx:1.27
```

!!! warning "If Stashyard runs in the same cluster"
    Never pull Stashyard's own image, or the images of what it needs (its database, the ingress controller,
    cert-manager, CSI and CNI drivers), through Stashyard. During a node upgrade every pod pulls its image again; if
    all Stashyard replicas are rescheduled at once, none can start, and the cluster stays stuck. Follow
    [Run Stashyard as your cluster's registry](../operations/cluster-registry.md): external bootstrap images pinned
    by digest, spread replicas, surge upgrades, and a recovery procedure.

Run the registry behind HTTPS: Docker accepts plain HTTP only for `localhost` or addresses listed in
`insecure-registries`. More on authentication, cloud registries and storage is in
[Docker and OCI images](../formats/docker.md).

## What you get on top of a cache

- **Scans and blocking.** Every image is scanned with Trivy before it is first served (the container image bundles
  Trivy; elsewhere set `vulnerabilities.trivy.path`), and the repository's
  [vulnerability policy](../vulnerabilities.md#container-images) can block images with critical or high findings.
- **Upstream outages and rate limits handled.** Cached tags are served while Docker Hub is down, and a `429` from
  Docker Hub is waited out and retried instead of failing every pull
  ([upstream rate limits](../configuration.md#upstream-rate-limits)).
- **One download per cluster.** When many nodes ask for the same uncached layer at once, one fetches it and the
  others wait ([high availability](../ha.md)).
- **Cleanup.** Tag-based [cleanup rules](../cleanup.md) keep the cache from growing forever.

Other registries work the same way: `https://ghcr.io`, `https://quay.io`, `https://mcr.microsoft.com`, Amazon ECR
and Azure Container Registry, each as its own remote in the same virtual repository.
