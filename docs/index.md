# Stashyard

Stashyard is a fully open source (Apache-2.0) universal artifact repository: it caches external registries, hosts
your own packages, scans everything, blocks and reports vulnerable artifacts, and scales horizontally from one node
to many. Every feature is in the open source build, high availability, SSO, RBAC, vulnerability blocking and
cleanup policies included. There is no paid tier.

## Start here

- **Try it:** the [quick start](https://github.com/InfiniteDepo/stashyard#quick-start) runs two nodes behind a load
  balancer with `docker compose`.
- **Install:** on [Kubernetes and AKS](install/kubernetes-aks.md) with the Helm chart, on a
  [VM with systemd](install/vm.md), or on [Proxmox VE](install/proxmox.md).
- **Configure:** every setting is in [Configuration](configuration.md); repositories, users and permissions can be
  kept in Git with [configuration as code](config-as-code.md).
- **Connect your clients:** each format's page has the "set me up" snippets, from
  [Docker and OCI images](formats/docker.md) and [npm](formats/npm.md) to [Maven and Gradle](formats/maven.md),
  [PyPI](formats/pypi.md) and [generic files](formats/generic.md).
- **Automate:** the [REST API](api.md) and the `stashyard` [command line](cli.md).

## What it does

- Remote (caching proxy), local (hosted) and virtual (aggregated) repositories for 25 formats.
- A [vulnerability gate](vulnerabilities.md) on OSV advisories and Trivy, with block or report policies,
  exceptions, reports and SBOMs.
- Local, OIDC, SAML and LDAP sign-in, groups, permission targets, self-service expiring API keys and keyless CI.
- Stateless nodes on PostgreSQL and Azure Blob, S3-compatible or filesystem storage.
- [Cleanup and retention](cleanup.md) with previews, trash, restore and legal holds.
- [Metrics, tracing and health checks](observability.md).

How it is built is in [Architecture](architecture.md); the scope and the reasons behind the design are in the
[requirements](requirements.md) and the [architecture decision records](adr/README.md).
