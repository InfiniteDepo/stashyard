# Stashyard

Stashyard is a fully open source (Apache-2.0) universal artifact repository: it caches external registries, hosts
your own packages, scans everything, blocks and reports vulnerable artifacts, and scales horizontally from one node
to many. Every feature is in the open source build: high availability, SSO, RBAC, vulnerability blocking and
cleanup policies included. There is no paid tier.

> **Status:** early development. The core platform (generic files with local, remote and virtual repositories,
> HA across nodes) and sign-in and access (local, OIDC and SAML login, groups, permission targets, expiring API
> keys, keyless CI, audit log) and the vulnerability gate (OSV advisories, block or report policies, exceptions,
> reports and SBOMs), cleanup and retention (path rules, previews, trash and restore, legal holds) and the web
> portal work. Package formats are in progress: Docker/OCI images (with Trivy scans and tag-based cleanup) work.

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

## Planned features

- Remote (caching proxy), local (hosted) and virtual (aggregated) repositories for every format
- Docker/OCI, npm, Maven, Gradle, PyPI, RubyGems, Go modules, NuGet, Cargo, Helm, apt, apk, RPM, Conda, Composer,
  Terraform, Conan, CocoaPods, Pub, Swift, CRAN, Hugging Face, Git LFS, Ansible Galaxy, Vagrant and generic files
- Vulnerability gate (OSV + Trivy) with exceptions, reports and SBOMs
- OIDC, SAML, LDAP and local login; groups; permission targets; self-service expiring API keys; keyless CI
- Stateless nodes on PostgreSQL plus Azure Blob, S3-compatible or filesystem storage
- Per-path cleanup and retention with dry-run and restore, tag-based for container images
- Helm chart, container image, docker compose and systemd deployments

## Development

Requires Go (the version in `go.mod`), Node.js 22 for the portal and, for `make lint`,
[golangci-lint](https://golangci-lint.run/) v2.

```sh
make build             # bin/stashyard, with the portal built in (make build-go skips the portal)
make dev               # portal dev server with hot reload on :5173 (needs a node on :8080: make run)
make test              # unit tests with the race detector (integration tests skip without services)
make test-integration  # start PostgreSQL, Garage (S3) and Azurite in containers, run every test (with the
                       # Gherkin features in test/bdd/features and the authorization matrix over every route)
make compose-up        # two-node stack on :8080, then:
make test-ha           # multi-node tests (read-after-write, single-flight, a node killed mid-upload and
                       # mid-download, PostgreSQL restarted and crashed)
make test-ha-upgrade   # rolling upgrade under load from origin/main (BASE=<ref>) to this checkout
make test-registry     # OCI conformance and every package client against the compose stack
make live-up && make test-live  # real packages from npmjs, PyPI, Maven Central, the Gradle Plugin Portal, MCR,
                       # ghcr.io, rubygems.org, proxy.golang.org, nuget.org, crates.io, Helm repositories, Packagist,
                       # conda-forge, CRAN and pub.dev through a recording proxy: checksums, cache with the upstream
                       # cut off, single-flight, TTL, CVE gate (LIVE_FORMATS=go,cargo picks formats)
make fuzz              # every Go fuzz target for FUZZTIME (10s by default; nightly runs 3m each)
make e2e               # Playwright browser tests on the compose stack with Keycloak; make e2e-down to stop it
make check             # vet, lint, license headers, Go tests and portal checks, as CI runs them
```

All settings are in [docs/configuration.md](docs/configuration.md).

## Documentation

- [Requirements](docs/requirements.md): scope and the source of truth for phase 1
- [Web portal](docs/portal.md)
- [Install on Kubernetes (AKS, Helm chart)](docs/install/kubernetes-aks.md)
- [Install on a VM (systemd)](docs/install/vm.md)
- [Install on Proxmox VE](docs/install/proxmox.md)
- [Configuration](docs/configuration.md)
- [Configuration as code](docs/config-as-code.md)
- [Observability (metrics, Grafana dashboard, tracing, health)](docs/observability.md)
- [Performance (targets, load and memory tests, benchmarks)](docs/performance.md)
- [Generic files](docs/formats/generic.md)
- [Docker and OCI images](docs/formats/docker.md)
- [npm packages](docs/formats/npm.md)
- [Maven and Gradle](docs/formats/maven.md)
- [Python packages (PyPI)](docs/formats/pypi.md)
- [Ruby gems (RubyGems and Bundler)](docs/formats/rubygems.md)
- [Go modules (GOPROXY)](docs/formats/go.md)
- [NuGet packages (NuGet v3)](docs/formats/nuget.md)
- [Rust crates (Cargo sparse registry)](docs/formats/cargo.md)
- [Helm charts (classic chart repositories)](docs/formats/helm.md)
- [Debian and Ubuntu packages (apt)](docs/formats/apt.md)
- [Alpine packages (apk)](docs/formats/apk.md)
- [RPM packages (dnf and yum)](docs/formats/rpm.md)
- [Conda packages (conda, mamba)](docs/formats/conda.md)
- [PHP packages (Composer)](docs/formats/composer.md)
- [Terraform modules and providers](docs/formats/terraform.md)
- [C and C++ packages (Conan 2)](docs/formats/conan.md)
- [Swift and Objective-C pods (CocoaPods)](docs/formats/cocoapods.md)
- [Dart and Flutter packages (Pub)](docs/formats/pub.md)
- [Swift packages (Swift package registry)](docs/formats/swift.md)
- [R packages (CRAN)](docs/formats/cran.md)
- [Models and datasets (Hugging Face)](docs/formats/huggingface.md)
- [Large files in Git (Git LFS)](docs/formats/gitlfs.md)
- [Ansible collections (Ansible Galaxy)](docs/formats/ansible.md)
- [Vagrant boxes (Vagrant Cloud API)](docs/formats/vagrant.md)
- [Vulnerability gate](docs/vulnerabilities.md)
- [Cleanup and retention](docs/cleanup.md)
- [REST API (OpenAPI)](api/openapi.yaml)
- [Architecture decision records](docs/adr/README.md)

## License

[Apache-2.0](LICENSE)
