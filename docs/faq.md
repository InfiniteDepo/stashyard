---
title: "FAQ: the free self-hosted artifact repository"
description: "Answers about Stashyard: is it free, is HA free, which formats it supports, moving from Artifactory or Nexus, air-gapped use, vulnerability blocking, NAS, Pi."
faq_schema: true
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Frequently asked questions

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository. It proxies and caches public
registries, hosts your own packages in 29 formats, and blocks vulnerable or malicious packages, with high
availability, single sign-on and every other feature in the open source build. The answers below link to the
pages with the details. (The questions and answers on this page also feed its FAQPage structured data.)

## Cost and licence

### Is Stashyard free?

Yes. Stashyard is licensed under Apache-2.0 and has no paid tier, no enterprise edition and no licence key. Every
feature is in the open source build: high availability, SSO, SCIM, role-based access, vulnerability blocking,
replication and cleanup policies included ([ADR 0002](adr/0002-apache-2-license-everything-open.md)). You pay
only for the machines, database and storage you run it on.

### Is high availability free too?

Yes. Run any number of identical, stateless nodes behind a load balancer, on one PostgreSQL database and one object
store (Azure Blob, S3-compatible or a shared filesystem). There is nothing to unlock: the same binary runs one node
or many. See [High availability](ha.md).

### Who maintains Stashyard, and is there commercial support?

Stashyard is an open source project on [GitHub](https://github.com/InfiniteDepo/stashyard), governed as
[GOVERNANCE.md](https://github.com/InfiniteDepo/stashyard/blob/main/GOVERNANCE.md) describes. There is no
company selling support for it: report problems and ask questions in GitHub issues, and report security problems
privately as [SECURITY.md](https://github.com/InfiniteDepo/stashyard/blob/main/SECURITY.md) describes.

### Is it ready for production?

The first calendar-versioned release, v2026.12.0, shipped in December 2026. Every feature is tested in CI with the
real package clients and, nightly, against the real public registries; multi-node failure tests (nodes killed
mid-download, PostgreSQL restarts, rolling upgrades) run on every pull request. It is a young project, so expect
rough edges in the first releases, and run it alongside your current repository before you switch.

## Formats and features

### Which package formats does Stashyard support?

29 formats, each with local (hosted), remote (caching proxy) and virtual (aggregated) repositories: Docker and OCI
images, npm, Maven and Gradle, PyPI, RubyGems, Go modules, NuGet, Cargo, Helm, apt, apk, RPM, Conda, Composer,
Terraform, Conan, CocoaPods, Pub, Swift, CRAN, Hex, Hugging Face, Git LFS, Ansible Galaxy, Puppet Forge, Chef
Supermarket, Bazel modules, Vagrant and generic files.
Each [format page](formats/docker.md) has the client set-up and what is tested.

### Can Stashyard cache Docker Hub and avoid its pull rate limits?

Yes. A remote Docker repository pointed at `https://registry-1.docker.io` pulls each image layer and manifest once
and serves every later pull from its cache, so your machines stop counting against Docker Hub's limits. Add a
Docker Hub account to the remote to raise the limit for the pulls that still go upstream. See
[Docker Hub rate-limit cache](use-cases/docker-hub-cache.md).

### How does vulnerability blocking work?

Stashyard imports [OSV](https://osv.dev) advisories into PostgreSQL every hour and checks each download against them
and the repository's policy, at download time, so a version becomes blocked as soon as an advisory for it arrives.
Container images are scanned with Trivy before they are first served. A blocked download gets `403` with a message
the package manager prints, naming the advisories and linking to an exception request. Policies are block,
report-only or off per repository, with severity, licence and minimum-age rules. See
[Vulnerability gate](vulnerabilities.md).

### Does it block malicious packages?

Yes. The OSV feeds include the OpenSSF malicious packages reports (`MAL-` advisories) for npm, PyPI and other
ecosystems. A known malicious version fails the policy whatever its severity settings, and only an administrator
can make an exception for one. See [Known malicious packages](vulnerabilities.md#known-malicious-packages).

### Which sign-in methods does Stashyard support?

Local users, OpenID Connect, SAML 2.0, GitHub and LDAP or Active Directory, with groups mapped from the identity
provider, SCIM 2.0 provisioning (Microsoft Entra ID, Okta and others), self-service expiring API keys, service
accounts and keyless CI, where a CI job's OIDC token is exchanged for a short-lived key. See
[Configuration](configuration.md#single-sign-on) and [SCIM](how-to/scim.md).

### Can I keep the configuration in Git?

Yes. One YAML document declares users, groups, repositories, permissions, CI trust rules and settings, applied at
startup or with `stashyard apply` ([configuration as code](config-as-code.md)). There is also a
[Terraform and OpenTofu provider](terraform-provider.md).

### Does Stashyard replicate between data centres?

Yes. [Cross-site replication](replication.md) copies local repositories from their home site to read-only
replicas at other sites, each with its own database and storage. A replica can be promoted in a planned switchover
or after its home site is lost.

## Migrating

### How do I migrate from JFrog Artifactory?

`stashyard admin artifactory-import` copies the configuration in one step: repositories, users, groups and
permission targets, with a dry run first ([Import from Artifactory](how-to/artifactory-import.md)); it does not copy
artifacts yet. For those, run Stashyard next to Artifactory: create remote repositories whose upstream is each
Artifactory repository's URL, group them with the public upstreams in virtual repositories, and move clients over
one team at a time; artifacts are cached as they are used. Publish new builds to Stashyard local repositories, and
copy the artifacts you must keep with each format's own client. An Artifactory-compatible API subset for the JFrog
CLI and existing scripts is being rolled out, off by default: today `jf c add` and `jf rt ping` connect,
repositories can be listed, `jf rt upload`, `jf rt download`, `jf rt search`, `jf rt delete`, `jf rt set-props` and
`jf rt delete-props` work, and scripts can use the storage API (file and folder info, listings, properties) and AQL;
the quick searches are planned ([Artifactory API](artifactory.md)). See
[Stashyard vs Artifactory](compare/artifactory.md).

### How do I migrate from Sonatype Nexus Repository?

The same way: point Stashyard remote repositories at your Nexus repositories, put them in virtual repositories
with the public upstreams, switch clients to Stashyard, and republish what must be kept. Repository names and
kinds map closely: Nexus hosted, proxy and group repositories are Stashyard local, remote and virtual
repositories. See [Stashyard vs Nexus](compare/nexus.md).

## Running it

### What does Stashyard need to run?

One static binary (or the container image), PostgreSQL, and storage: a local or shared filesystem, an
S3-compatible store or Azure Blob. There is no Redis, message broker or search cluster. Install it with the
[Helm chart](install/kubernetes-aks.md), [systemd on a VM](install/vm.md), on [Proxmox VE](install/proxmox.md)
or with Docker Compose.

### Can it run air-gapped or offline?

Yes. Clients can reach only Stashyard while it alone reaches the internet, or the whole installation can be
offline: the vulnerability gate reads OSV exports from a directory or from uploads, and Trivy runs with an offline
database. See [Air-gapped and offline mirrors](use-cases/air-gapped-mirror.md).

### Can I run Stashyard on a NAS or a Raspberry Pi?

The container image is multi-architecture (linux/amd64 and linux/arm64), and release binaries are built for both,
so it runs on Intel and ARM NAS models and on a Raspberry Pi 4 or 5 running a 64-bit OS. One node with PostgreSQL and filesystem storage
is enough for a homelab. ARM hardware is not part of CI, and Trivy image scans need the most memory; they can be
turned off. See [Homelab and NAS](use-cases/homelab-nas.md).

### Can I use Stashyard as a CI cache for GitHub Actions or GitLab?

Yes. Point the jobs' package managers at Stashyard virtual repositories, so dependencies come from a cache close to
your runners, and let jobs sign in without stored secrets through keyless CI. See
[CI cache for GitHub Actions and GitLab](use-cases/ci-cache.md).

### How is Stashyard monitored?

Each node serves Prometheus metrics, health and readiness endpoints, and JSON logs, and can send OpenTelemetry
traces; a Grafana dashboard is in the repository. See [Observability](observability.md).

### How are releases versioned and verified?

Releases use calendar versions, `vYYYY.M.N`. Each ships binaries for Linux, macOS and Windows, a multi-arch image,
the Helm chart and SBOMs, signed with cosign keyless and with SLSA provenance. See
[Releases and versions](releasing.md).
