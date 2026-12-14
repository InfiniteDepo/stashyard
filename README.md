# Stashyard

Stashyard is a fully open source (Apache-2.0) universal artifact repository: it caches external registries, hosts
your own packages, scans everything, blocks and reports vulnerable artifacts, and scales horizontally from one node
to many. Every feature is in the open source build: high availability, SSO, RBAC, vulnerability blocking and
cleanup policies included. There is no paid tier.

> **Status:** phase 1 is feature complete and heading for its first release. Every feature below works and is
> tested in CI; expect rough edges in the first releases.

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
[CRAN](docs/formats/cran.md), [Hugging Face](docs/formats/huggingface.md),
[Git LFS](docs/formats/gitlfs.md), [Ansible Galaxy](docs/formats/ansible.md), [Vagrant](docs/formats/vagrant.md),
[configuration](docs/configuration.md) and
[config as code](docs/config-as-code.md).

## Features

- Remote (caching proxy), local (hosted) and virtual (aggregated) repositories for 25 formats: Docker/OCI, npm,
  Maven and Gradle, PyPI, RubyGems, Go modules, NuGet, Cargo, Helm, apt, apk, RPM, Conda, Composer, Terraform,
  Conan, CocoaPods, Pub, Swift, CRAN, Hugging Face, Git LFS, Ansible Galaxy, Vagrant and generic files. Every format
  is tested with its real clients, and the 24 package formats (all but generic files, which have no public
  registry) are tested against their real public registries: every pull request installs real packages of each
  through the stack, and the nightly run installs every package in [`test/live/packages.json`](test/live/packages.json).
  See the [feature matrix](#feature-matrix).
- [Vulnerability gate](docs/vulnerabilities.md): OSV advisories and Trivy image scans (and, optionally, package
  archive content scans), with block or report-only policies per repository, license and minimum-age rules,
  exceptions and exception requests, reports and SBOMs. Packages reported as malware (OpenSSF `MAL-` advisories)
  are blocked whatever the policy's severities, and only an administrator can make an exception for one.
- Local, OIDC, SAML, GitHub and LDAP/Active Directory sign-in; groups; permission targets; self-service expiring API
  keys with expiry reminders; [service accounts](docs/how-to/service-accounts.md) whose keys their owner group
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

Later, outside phase 1: replication between clusters, a Terraform provider and an Artifactory-compatible API.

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
| [Hugging Face](docs/formats/huggingface.md) | yes | yes | yes | none (no OSV ecosystem) | yes | hf, huggingface_hub | yes |
| [Git LFS](docs/formats/gitlfs.md) | yes | yes | yes | none (no package coordinates) | yes | git lfs | yes |
| [Ansible Galaxy](docs/formats/ansible.md) | yes | yes | yes | none (no OSV ecosystem) | yes | ansible-galaxy | yes |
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

The documentation site is built from `docs/` with MkDocs (`mkdocs serve`, see `mkdocs.yml`). Its pages:

- [Home](docs/index.md)
- Install:
  - [Kubernetes (AKS, Helm chart)](docs/install/kubernetes-aks.md)
  - [VM (systemd)](docs/install/vm.md)
  - [Proxmox VE](docs/install/proxmox.md)
- Configure:
  - [Configuration](docs/configuration.md)
  - [Configuration as code](docs/config-as-code.md)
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
  - [Rotate the master key](docs/how-to/rotate-master-key.md)
  - [Observability](docs/observability.md)
  - [High availability](docs/ha.md)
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
  - [Hugging Face](docs/formats/huggingface.md)
  - [Git LFS](docs/formats/gitlfs.md)
  - [Ansible Galaxy](docs/formats/ansible.md)
  - [Vagrant](docs/formats/vagrant.md)
- Reference:
  - [REST API overview](docs/api.md)
  - [REST API reference](docs/api-reference.md), generated on the docs site from [`api/openapi.yaml`](api/openapi.yaml)
  - [CLI reference](docs/cli.md)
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
    - [Template for new records](docs/adr/0000-template.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) (setup, tests, adding a format, DCO sign-off), the
[code of conduct](CODE_OF_CONDUCT.md), [governance](GOVERNANCE.md) and, for vulnerabilities,
[SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
