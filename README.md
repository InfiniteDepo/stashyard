# Stashyard: free, open source universal artifact repository

**Self-hosted Docker, npm, Maven, PyPI and Go proxy and private registry for 29 formats: a free, Apache-2.0
alternative to JFrog Artifactory and Sonatype Nexus, with high availability, SSO and vulnerability blocking
included.**

[![CI](https://github.com/InfiniteDepo/stashyard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/InfiniteDepo/stashyard/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/InfiniteDepo/stashyard)](https://github.com/InfiniteDepo/stashyard/releases/latest)
[![License: Apache-2.0](https://img.shields.io/github/license/InfiniteDepo/stashyard)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-infinitedepo.github.io%2Fstashyard-blue)](https://infinitedepo.github.io/stashyard/)

Stashyard is a fully open source (Apache-2.0) universal artifact repository: it caches external registries, hosts
your own packages, scans everything, blocks and reports vulnerable artifacts, and scales horizontally from one node
to many. Every feature is in the open source build: high availability, SSO, RBAC, vulnerability blocking and
cleanup policies included. There is no paid tier.

> **Status:** the first calendar-versioned release, [v2026.12.0](https://github.com/InfiniteDepo/stashyard/releases), shipped in
> December 2026. Every feature below works and is tested in CI; expect rough edges in the first releases.

**Documentation:** <https://infinitedepo.github.io/stashyard/>. If Stashyard is useful to you, please
[star it on GitHub](https://github.com/InfiniteDepo/stashyard) and [contribute](CONTRIBUTING.md): issues, docs and
code are all welcome.

## What is Stashyard?

Stashyard is a **free, Apache-2.0, self-hosted universal artifact repository**. It stores and serves the packages
and container images your builds use and produce, in 29 formats, through three kinds of repository:

- **remote** repositories, caching proxies of public registries such as Docker Hub, npmjs, PyPI and Maven Central;
- **local** repositories, private registries for your own packages and images;
- **virtual** repositories, one address that combines several of the others.

Every download passes a vulnerability gate that can block vulnerable and known malicious packages. Stashyard is
one static Go binary on PostgreSQL, with Azure Blob, S3-compatible or filesystem storage, and runs as one node or
many behind a load balancer. It fills the role of JFrog Artifactory or Sonatype Nexus Repository, without a paid
tier: high availability, SSO, SCIM, replication and vulnerability blocking are all in the open source build.

## Why Stashyard (vs Artifactory/Nexus)

- **Everything is free.** As of December 2026, per their public pricing pages and docs, Artifactory lists high
  availability, SCIM and multi-site replication in its Enterprise tiers, and Nexus lists HA, SSO and replication as
  Pro features and caps its free Community Edition's usage. Stashyard has no tiers, no usage limits and no licence
  key. The comparisons, with sources, are on the docs site:
  [vs Artifactory](https://infinitedepo.github.io/stashyard/compare/artifactory/),
  [vs Nexus](https://infinitedepo.github.io/stashyard/compare/nexus/) and
  [vs Harbor, Gitea and GitHub Packages](https://infinitedepo.github.io/stashyard/compare/harbor-gitea-github-packages/).
- **Open source, all of it.** Apache-2.0, developed in the open, so you can audit and patch what runs your
  software supply chain.
- **Simple to run.** One binary and PostgreSQL; no Redis, broker or search cluster.
- **Supply-chain security built in.** OSV and Trivy checks on every download, malware blocking, licence and
  minimum-age rules, exceptions and SBOMs.
- **Honest about the gaps.** Artifactory supports many more formats, and Nexus has a few Stashyard lacks (p2,
  Bower); both offer SaaS and commercial support, and the Artifactory-compatible API so far covers connecting, listing
  repositories, files (`jf rt upload`, `download`, `delete`), the storage API and AQL (`jf rt search`), not yet the
  quick searches: see
  "Where they are stronger" on each comparison page.

_JFrog and Artifactory are trademarks of JFrog Ltd.; Sonatype and Nexus are trademarks of Sonatype, Inc.; Harbor is
a trademark of The Linux Foundation; Gitea and GitHub are trademarks of their respective owners. They are used here
only to identify those products; Stashyard is not affiliated with or endorsed by them._

Common uses: a [Docker Hub rate-limit cache](https://infinitedepo.github.io/stashyard/use-cases/docker-hub-cache/),
an [air-gapped mirror](https://infinitedepo.github.io/stashyard/use-cases/air-gapped-mirror/), a
[CI cache for GitHub Actions and GitLab](https://infinitedepo.github.io/stashyard/use-cases/ci-cache/) and a
[homelab or NAS](https://infinitedepo.github.io/stashyard/use-cases/homelab-nas/) package cache. Questions are
answered in the [FAQ](https://infinitedepo.github.io/stashyard/faq/).

## Quick start

```sh
docker compose -f deploy/compose/docker-compose.yml up -d --build --wait
ADMIN=admin:local-dev-password   # the compose stack's initial admin; change it for anything but local evaluation

curl -u $ADMIN -X POST localhost:8080/api/v1/repositories \
  -d '{"name":"files","format":"generic","kind":"local","anonymousRead":true}'
echo hello > hello.txt
curl -u $ADMIN -T hello.txt localhost:8080/generic/files/hello.txt
curl localhost:8080/generic/files/hello.txt   # anonymous read, enabled for this repository

# Create an API key for scripts and package clients (shown once; expires in 30 days)
curl -u $ADMIN -X POST localhost:8080/api/v1/tokens -d '{"name":"laptop","expiresIn":"30d"}'
```

This starts two Stashyard nodes behind nginx on port 8080, with PostgreSQL and Azurite (Azure Blob emulator). Open
<http://localhost:8080/> for the [web portal](docs/portal.md).
Repositories are private unless `anonymousRead` is set; grant access with groups and permission targets. See
[generic files](docs/formats/generic.md), [Docker/OCI images](docs/formats/docker.md), [npm](docs/formats/npm.md),
[Maven and Gradle](docs/formats/maven.md), [PyPI](docs/formats/pypi.md),
[RubyGems](docs/formats/rubygems.md), [Go modules](docs/formats/go.md), [NuGet](docs/formats/nuget.md),
[Cargo](docs/formats/cargo.md), [Helm charts](docs/formats/helm.md), [apt](docs/formats/apt.md),
[apk](docs/formats/apk.md), [RPM](docs/formats/rpm.md), [Conda](docs/formats/conda.md),
[Composer](docs/formats/composer.md), [Terraform](docs/formats/terraform.md), [Conan](docs/formats/conan.md),
[CocoaPods](docs/formats/cocoapods.md), [Pub](docs/formats/pub.md), [Swift](docs/formats/swift.md),
[CRAN](docs/formats/cran.md), [Hex](docs/formats/hex.md), [Hugging Face](docs/formats/huggingface.md),
[Git LFS](docs/formats/gitlfs.md), [Ansible Galaxy](docs/formats/ansible.md), [Puppet Forge](docs/formats/puppet.md),
[Chef Supermarket](docs/formats/chef.md), [Bazel modules](docs/formats/bazel.md), [Vagrant](docs/formats/vagrant.md),
[configuration](docs/configuration.md) and
[config as code](docs/config-as-code.md).

## Features

- Remote (caching proxy), local (hosted) and virtual (aggregated) repositories for 29 formats: Docker/OCI, npm,
  Maven and Gradle, PyPI, RubyGems, Go modules, NuGet, Cargo, Helm, apt, apk, RPM, Conda, Composer, Terraform,
  Conan, CocoaPods, Pub, Swift, CRAN, Hex, Hugging Face, Git LFS, Ansible Galaxy, Puppet Forge, Chef Supermarket,
  Bazel modules, Vagrant and generic files. Every format is tested with its real clients, and the 28 package formats (all but generic files, which have no public
  registry) are tested against their real public registries: every pull request installs real packages of each
  through the stack, and the nightly run installs every package in [`test/live/packages.json`](test/live/packages.json).
  See the [feature matrix](#feature-matrix).
- [Vulnerability gate](docs/vulnerabilities.md): OSV advisories and Trivy image scans (and, optionally, package
  archive content scans), with block or report-only policies per repository, license and minimum-age rules,
  exceptions and exception requests, reports and SBOMs. Packages reported as malware (OpenSSF `MAL-` advisories)
  are blocked whatever the policy's severities, and only an administrator can make an exception for one.
- Local, OIDC, SAML, GitHub and LDAP/Active Directory sign-in; [SCIM 2.0 provisioning](docs/how-to/scim.md);
  groups; permission targets; self-service expiring API keys with expiry reminders; [service accounts](docs/how-to/service-accounts.md) whose keys their owner group
  manages; [keyless CI](docs/configuration.md#keyless-ci) (a CI job's OIDC token exchanged for a short-lived key);
  audit log.
- [Artifact properties](docs/properties.md): key/value labels on artifacts, set with their own permission and
  searchable.
- [Build info and promotion](docs/how-to/builds.md): CI jobs record what a build produced and consumed, and a
  release manager promotes it, copying or moving its artifacts to another repository (a local generic
  repository).
- [Webhooks](docs/how-to/webhooks.md): signed `POST`s for repository and account events, delivered through a
  transactional outbox with retries and a delivery log.
- [Export targets](docs/how-to/export-targets.md): files uploaded to a generic local repository copied to Azure
  Blob or S3, verified, through a transactional outbox.
- [Storage usage and quotas](docs/how-to/storage-quotas.md): usage counted per repository, with soft and hard
  limits on local repositories.
- [Overwrite and immutability rules](docs/how-to/overwrite-rules.md): an ordered list of `{pattern, allow}` rules
  per local repository decides, by path or tag, whether an upload may replace what is stored (the first matching
  rule wins; `allowOverwrite` decides paths no rule matches), so a Docker `latest` tag or Maven snapshots can move
  while releases stay immutable. Uploading the same content again always succeeds, except that npm publishes a
  version only once, as the npm registry does.
- [Cleanup and retention](docs/cleanup.md): per-path rules with dry-run, trash, restore and legal holds, tag-based
  for container images.
- [High availability](docs/ha.md): stateless nodes on PostgreSQL (including Azure Database for PostgreSQL with
  Entra ID), with cluster-wide single-flight downloads; nodes follow a database failover to the new primary without
  a restart. Azure Blob, S3-compatible or filesystem storage, with an optional per-node disk cache. Secrets from
  files, the environment or Azure Key Vault.
- [Cross-site replication](docs/replication.md): local repositories copied from their home site to read-only
  replicas at other sites, with planned switchover and failover promotion.
- [Master key rotation](docs/how-to/rotate-master-key.md): stored secrets are envelope-encrypted and name their
  master key; previous keys stay decrypt-only while `stashyard admin rewrap` moves every value to the new key, and
  the `stashyard_secrets_on_old_keys` and `stashyard_secrets_unreadable` metrics show when the old key can go.
  Derived keys (apt and rpm signing) survive the rotation.
- Web portal, REST API ([OpenAPI](api/openapi.yaml)), an admin [CLI](docs/cli.md), and configuration as code with
  export and import
- Prometheus metrics, OpenTelemetry tracing and a Grafana dashboard
- Helm chart, container image, docker compose and systemd deployments
- A release pipeline for calendar-versioned tags (`vYYYY.M.N`, such as `v2026.12.0`): binaries for Linux, macOS
  and Windows, a multi-arch image, the Helm chart, SBOMs, cosign keyless signatures and SLSA provenance
  ([SECURITY.md](SECURITY.md) shows how to verify them). Install from the binaries, the image or the chart:
  `go install` does not work with these tags ([releases and versions](docs/releasing.md))

Also available: a [Terraform and OpenTofu provider](docs/terraform-provider.md). Being rolled out: an
Artifactory-compatible API subset, so the JFrog CLI and existing scripts work against Stashyard
([Artifactory API](docs/artifactory.md)). Today, off by default, it connects the CLI (`jf c add`, `jf rt ping`),
lists repositories, uploads, downloads, searches and deletes files (`jf rt upload`, `download`, `search`, `delete`,
curl scripts), sets properties (`jf rt set-props`, `delete-props`), and serves the storage API (file and folder info,
listings, properties) and AQL to scripts; the quick searches are planned.

## Feature matrix

Every format supports local, remote and virtual repositories and cleanup (local repositories and remote caches).

| Format | Local | Remote | Virtual | Vulnerability checks | Cleanup | Real-client tests | Live upstream tests |
| --- | :-: | :-: | :-: | --- | :-: | --- | :-: |
| [Docker and OCI images](docs/formats/docker.md) | yes | yes | yes | Trivy image scan | yes (by tag) | OCI conformance suite, docker, podman, oras | yes |
| [npm](docs/formats/npm.md) | yes | yes | yes | OSV | yes | npm, pnpm, Yarn | yes |
| [Maven and Gradle](docs/formats/maven.md) | yes | yes | yes | OSV | yes | mvn, Gradle | yes |
| [PyPI](docs/formats/pypi.md) | yes | yes | yes | OSV | yes | pip, twine, uv | yes |
| [RubyGems](docs/formats/rubygems.md) | yes | yes | yes | OSV | yes | gem, Bundler | yes |
| [Go modules](docs/formats/go.md) | yes | yes | yes | OSV | yes | go | yes |
| [NuGet](docs/formats/nuget.md) | yes | yes | yes | OSV | yes | dotnet | yes |
| [Cargo](docs/formats/cargo.md) | yes | yes | yes | OSV | yes | cargo | yes |
| [Helm](docs/formats/helm.md) | yes | yes | yes | none (no OSV ecosystem) | yes | helm | yes |
| [apt](docs/formats/apt.md) | yes | yes | yes | OSV, with the repository's `distribution` set | yes | apt-get | yes |
| [apk](docs/formats/apk.md) | yes | yes | yes | OSV, with the repository's `distribution` set | yes | apk | yes |
| [RPM](docs/formats/rpm.md) | yes | yes | yes | OSV, with the repository's `distribution` set | yes | dnf | yes |
| [Conda](docs/formats/conda.md) | yes | yes | yes | none (no OSV ecosystem) | yes | conda | yes |
| [Composer](docs/formats/composer.md) | yes | yes | yes | OSV | yes | composer | yes |
| [Terraform](docs/formats/terraform.md) | yes | yes | yes | none (no OSV ecosystem) | yes | terraform | yes |
| [Conan](docs/formats/conan.md) | yes | yes | yes | OSV | yes | conan | yes |
| [CocoaPods](docs/formats/cocoapods.md) | yes | yes | yes | none (no OSV ecosystem) | yes | pod | yes |
| [Pub](docs/formats/pub.md) | yes | yes | yes | OSV | yes | dart pub | yes |
| [Swift](docs/formats/swift.md) | yes | yes | yes | OSV | yes | swift (SwiftPM) | yes |
| [CRAN](docs/formats/cran.md) | yes | yes | yes | OSV | yes | R | yes |
| [Hex](docs/formats/hex.md) | yes | yes | yes | OSV | yes | mix, rebar3 | yes |
| [Hugging Face](docs/formats/huggingface.md) | yes | yes | yes | none (no OSV ecosystem) | yes | hf, huggingface_hub | yes |
| [Git LFS](docs/formats/gitlfs.md) | yes | yes | yes | none (no package coordinates) | yes | git lfs | yes |
| [Ansible Galaxy](docs/formats/ansible.md) | yes | yes | yes | none (no OSV ecosystem) | yes | ansible-galaxy | yes |
| [Puppet Forge](docs/formats/puppet.md) | yes | yes | yes | none (no OSV ecosystem) | yes | puppet module install, r10k | yes |
| [Chef Supermarket](docs/formats/chef.md) | yes | yes | yes | none (no OSV ecosystem) | yes | berks, knife supermarket | yes |
| [Bazel modules](docs/formats/bazel.md) | yes | yes | yes | none (no OSV ecosystem) | yes | bazel (Bzlmod) | yes |
| [Vagrant](docs/formats/vagrant.md) | yes | yes | yes | none (no OSV ecosystem) | yes | vagrant | yes |
| [Generic files](docs/formats/generic.md) | yes | yes | yes | OSV, for files uploaded with a package URL | yes | curl | no public registry |

- **Vulnerability checks:** "OSV" matches each package version against the [OSV](https://osv.dev) advisories of
  its ecosystem, including the known malicious packages OSV reports. With archive scanning turned on
  (`vulnerabilities.trivy.archives.enabled`), package files that have package coordinates and a scanned archive
  name (`.tgz`, `.tar.gz`, `.jar`, `.whl`, `.nupkg`, ... see [Package archives](docs/vulnerabilities.md#package-archives))
  are also content-scanned with Trivy, whatever their format. In every format the policy's license and
  minimum-age rules apply to artifacts that record a license or a publish time.
- **Real-client tests** run on every pull request against the compose stack (`test/clients`, `test/registry`),
  with each format's "Set me up" snippets run as the portal shows them; the nightly run repeats them with remotes
  on the real public registries.
- **Live upstream tests** (`test/live`) install real packages from each format's public registry through a
  recording proxy and check checksums, caching with the upstream cut off, single-flight and metadata refresh.

## Performance

Measured in CI on every pull request that changes code, with the numbers in each job's summary:

- **Cache hits**: metadata p99 under 50 ms with 100 clients pulling from one 2-vCPU node; blobs stream at network
  speed with constant memory, multi-GB uploads included.
- **Uploads**: up to 1 MiB, p99 under 100 ms; folder listings p99 under 100 ms and search p99 under 300 ms in a
  repository of 1M files.
- **Portal**: content visible and LCP within 150–250 ms (p95) on desktop, LCP within 2.5 s on a throttled phone,
  checked nightly; pull requests may not be more than 15% + 10 ms slower than main.
- **High availability**: a node killed under load fails under 1% of requests and is back to normal within 5 s
  (measured: none failed); writes resume within 30 s of a database failover (measured: under 1.5 s); a rolling
  upgrade fails no request; replicas follow their home site within seconds (p99 329 ms).
- **SLOs**: availability 99.9%, 99% of package reads within 1 s and uploads within 5 s, replicas within 60 s of
  their home, with multi-window burn-rate alerts and their runbooks, for Prometheus or the Helm chart.

See [Performance](docs/performance.md), [High availability](docs/ha.md#recovery-targets) and
[Observability](docs/observability.md#slos-and-alerts).

## Development

Requires Go (the version in `go.mod`), Node.js 22 for the portal and, for `make lint`,
[golangci-lint](https://golangci-lint.run/) v2.

```sh
make build             # bin/stashyard, with the portal built in (make build-go skips the portal)
make dev               # node on :8080 and portal on :5173, both with hot reload (configured as for make run)
make test              # unit tests with the race detector (integration tests skip without services)
make test-integration  # start PostgreSQL, Garage (S3) and Azurite in containers, run every test (with the
                       # Gherkin features in test/bdd/features and the authorization matrix over every route)
make compose-up        # two-node stack on :8080, then:
make test-ha           # multi-node tests (read-after-write, single-flight, a node killed mid-upload and
                       # mid-download, PostgreSQL restarted and crashed)
make test-ha-upgrade   # rolling upgrade under load from the latest release (BASE=<ref>) to this checkout
make test-registry     # OCI conformance and every package client against the compose stack
make live-up && make test-live  # real packages from every format's public registry (npmjs, PyPI, Maven
                       # Central, the Gradle Plugin Portal, MCR, ghcr.io, rubygems.org, proxy.golang.org, nuget.org,
                       # crates.io, Helm repositories, Packagist, conda-forge, CRAN, pub.dev, Debian, Alpine, Rocky
                       # Linux, Terraform, ConanCenter, CocoaPods, GitHub, Hugging Face, Galaxy, Vagrant Cloud)
                       # through a recording proxy: checksums, cache with the upstream cut off, single-flight, TTL,
                       # CVE gate (LIVE_FORMATS=go,cargo picks formats)
make fuzz              # every Go fuzz target for FUZZTIME (10s by default; nightly runs 3m each)
make e2e               # Playwright browser tests on the compose stack with Keycloak; make e2e-down to stop it
make check             # vet, lint, license headers, Go tests and portal checks, as CI runs them
```

All settings are in [docs/configuration.md](docs/configuration.md).

## Documentation

The documentation site, <https://infinitedepo.github.io/stashyard/>, is built from `docs/` with MkDocs
(`mkdocs serve`, see `mkdocs.yml`). Its pages:

- [Home](docs/index.md)
- [FAQ](docs/faq.md)
- Use cases:
  - [Docker Hub rate-limit cache](docs/use-cases/docker-hub-cache.md)
  - [Air-gapped and offline mirrors](docs/use-cases/air-gapped-mirror.md)
  - [CI cache for GitHub Actions and GitLab](docs/use-cases/ci-cache.md)
  - [Homelab and NAS](docs/use-cases/homelab-nas.md)
- Compare:
  - [Stashyard vs Artifactory](docs/compare/artifactory.md)
  - [Stashyard vs Nexus Repository](docs/compare/nexus.md)
  - [Stashyard vs Harbor, Gitea and GitHub Packages](docs/compare/harbor-gitea-github-packages.md)
- Install:
  - [Kubernetes (AKS, Helm chart)](docs/install/kubernetes-aks.md)
  - [VM (systemd)](docs/install/vm.md)
  - [Proxmox VE](docs/install/proxmox.md)
- Configure:
  - [Configuration](docs/configuration.md)
  - [Configuration as code](docs/config-as-code.md)
  - [Terraform and OpenTofu provider](docs/terraform-provider.md)
  - [Web portal](docs/portal.md)
  - [Artifact properties](docs/properties.md)
  - [Vulnerability gate](docs/vulnerabilities.md)
  - [Cleanup and retention](docs/cleanup.md)
  - [Export uploads to Azure Blob or S3](docs/how-to/export-targets.md)
  - [Storage usage and quotas](docs/how-to/storage-quotas.md)
  - [Overwrite and immutability rules](docs/how-to/overwrite-rules.md)
  - [Send repository events to webhooks](docs/how-to/webhooks.md)
  - [Build info and promotion](docs/how-to/builds.md)
  - [Service accounts and their keys](docs/how-to/service-accounts.md)
  - [Provision users with SCIM](docs/how-to/scim.md)
  - [Rotate the master key](docs/how-to/rotate-master-key.md)
  - [Observability](docs/observability.md)
  - [High availability](docs/ha.md)
  - [Replication](docs/replication.md)
  - [Replication runbook](docs/replication-runbook.md)
  - [Performance](docs/performance.md)
- Formats:
  - [Generic files](docs/formats/generic.md)
  - [Docker and OCI images](docs/formats/docker.md)
  - [npm](docs/formats/npm.md)
  - [Maven and Gradle](docs/formats/maven.md)
  - [PyPI](docs/formats/pypi.md)
  - [RubyGems](docs/formats/rubygems.md)
  - [Go modules](docs/formats/go.md)
  - [NuGet](docs/formats/nuget.md)
  - [Cargo](docs/formats/cargo.md)
  - [Helm charts](docs/formats/helm.md)
  - [apt](docs/formats/apt.md)
  - [apk](docs/formats/apk.md)
  - [RPM](docs/formats/rpm.md)
  - [Conda](docs/formats/conda.md)
  - [Composer](docs/formats/composer.md)
  - [Terraform](docs/formats/terraform.md)
  - [Conan](docs/formats/conan.md)
  - [CocoaPods](docs/formats/cocoapods.md)
  - [Pub](docs/formats/pub.md)
  - [Swift](docs/formats/swift.md)
  - [CRAN](docs/formats/cran.md)
  - [Hex](docs/formats/hex.md)
  - [Hugging Face](docs/formats/huggingface.md)
  - [Git LFS](docs/formats/gitlfs.md)
  - [Ansible Galaxy](docs/formats/ansible.md)
  - [Puppet Forge](docs/formats/puppet.md)
  - [Chef Supermarket](docs/formats/chef.md)
  - [Bazel modules](docs/formats/bazel.md)
  - [Vagrant](docs/formats/vagrant.md)
- Reference:
  - [REST API overview](docs/api.md)
  - [REST API reference](docs/api-reference.md), generated on the docs site from [`api/openapi.yaml`](api/openapi.yaml)
  - [CLI reference](docs/cli.md)
  - [Releases and versions](docs/releasing.md)
- Architecture:
  - [Overview](docs/architecture.md)
  - [Requirements](docs/requirements.md)
  - [Decision records](docs/adr/README.md)
    - [0001. Record architecture decisions](docs/adr/0001-record-architecture-decisions.md)
    - [0002. Apache-2.0, every feature open](docs/adr/0002-apache-2-license-everything-open.md)
    - [0003. Go backend, one static binary with embedded portal](docs/adr/0003-go-backend-single-binary.md)
    - [0004. PostgreSQL as the single source of truth; stateless nodes](docs/adr/0004-postgres-source-of-truth-stateless-nodes.md)
    - [0005. Content-addressed blob storage and the upload commit protocol](docs/adr/0005-content-addressed-blob-storage.md)
    - [0006. Postgres job queue, advisory locks and cluster single-flight](docs/adr/0006-postgres-job-queue-and-locks.md)
    - [0007. Each package format is a self-contained module](docs/adr/0007-format-module-interface.md)
    - [0008. A small built-in migration runner](docs/adr/0008-own-migration-runner.md)
    - [0009. Test the S3 driver against Garage](docs/adr/0009-s3-tests-against-garage.md)
    - [0010. Bootstrap token authorization until users and permissions exist](docs/adr/0010-bootstrap-authorization.md)
    - [0011. Identity and access: users, groups, permission targets and API keys in Postgres](docs/adr/0011-identity-and-access.md)
    - [0012. Vulnerability gate on OSV advisories imported into Postgres](docs/adr/0012-vulnerability-gate.md)
    - [0013. Cleanup and retention: planned runs, a trash table and legal holds](docs/adr/0013-cleanup-and-retention.md)
    - [0014. Web portal: a React build embedded in the binary, served at /ui/](docs/adr/0014-web-portal.md)
    - [0015. Container registry: images as artifact folders, tag-based cleanup and Trivy scans](docs/adr/0015-container-registry.md)
    - [0016. Export targets through a transactional outbox](docs/adr/0016-export-outbox.md)
    - [0017. Build info and promotion on the release pin](docs/adr/0017-build-info-and-promotion.md)
    - [0018. Cross-site replication: a pull feed from a single home per repository](docs/adr/0018-cross-site-replication.md)
    - [0019. SCIM provisioning bound to a sign-in provider](docs/adr/0019-scim-provisioning.md)
    - [0020. An Artifactory-compatible API subset under /artifactory](docs/adr/0020-artifactory-api.md)
    - [0021. Git on gitdepo, with Stashyard integration and MCP for packages and images](docs/adr/0021-git-server.md)
    - [Template for new records](docs/adr/0000-template.md)

For AI assistants and other tools, the site also serves [`llms.txt`](https://infinitedepo.github.io/stashyard/llms.txt)
and the full text of its key pages, [`llms-full.txt`](https://infinitedepo.github.io/stashyard/llms-full.txt).
To cite Stashyard, see [CITATION.cff](CITATION.cff).

## Contributing

Stars, issues and pull requests all help: [star the repository](https://github.com/InfiniteDepo/stashyard) to
follow releases, and [open an issue](https://github.com/InfiniteDepo/stashyard/issues) for a bug, a missing format or
a question. See [CONTRIBUTING.md](CONTRIBUTING.md) (setup, tests, adding a format, DCO sign-off), the
[code of conduct](CODE_OF_CONDUCT.md), [governance](GOVERNANCE.md) and, for vulnerabilities,
[SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
