# Stashyard

Stashyard is a fully open source (Apache-2.0) universal artifact repository: it caches external registries, hosts
your own packages, scans everything, blocks and reports vulnerable artifacts, and scales horizontally from one node
to many. Every feature is in the open source build: high availability, SSO, RBAC, vulnerability blocking and
cleanup policies included. There is no paid tier.

> **Status:** early development. The core platform (generic files with local, remote and virtual repositories,
> HA across nodes) and sign-in and access (local, OIDC and SAML login, groups, permission targets, expiring API
> keys, keyless CI, audit log) and the vulnerability gate (OSV advisories, block or report policies, exceptions,
> reports and SBOMs) and cleanup and retention (path rules, previews, trash and restore, legal holds) work;
> package formats and the portal are next.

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

This starts two Stashyard nodes behind nginx on port 8080, with PostgreSQL and Azurite (Azure Blob emulator).
Repositories are private unless `anonymousRead` is set; grant access with groups and permission targets. See
[generic files](docs/formats/generic.md), [configuration](docs/configuration.md) and
[config as code](docs/config-as-code.md).

## Planned features

- Remote (caching proxy), local (hosted) and virtual (aggregated) repositories for every format
- Docker/OCI, npm, Maven, Gradle, PyPI, RubyGems, Go modules, NuGet, Cargo, Helm, apt, apk, RPM, Conda, Composer,
  Terraform, Conan, CocoaPods, Pub, Swift, CRAN, Hugging Face, Git LFS, Ansible Galaxy, Vagrant and generic files
- Vulnerability gate (OSV + Trivy) with exceptions, reports and SBOMs (OSV gate done; Trivy with container images)
- OIDC, SAML, LDAP and local login; groups; permission targets; self-service expiring API keys; keyless CI
- Stateless nodes on PostgreSQL plus Azure Blob, S3-compatible or filesystem storage
- Per-path cleanup and retention with dry-run and restore (done for files; image tags with container images)
- Helm chart, container image, docker compose and systemd deployments

## Development

Requires Go (the version in `go.mod`) and, for `make lint`, [golangci-lint](https://golangci-lint.run/) v2.

```sh
make build             # bin/stashyard
make test              # unit tests with the race detector (integration tests skip without services)
make test-integration  # start PostgreSQL, Garage (S3) and Azurite in containers, run every test
make compose-up        # two-node stack on :8080, then:
make test-ha           # multi-node tests (read-after-write, single-flight, node killed mid-upload)
make check             # vet, lint, license headers and tests, as CI runs them
```

All settings are in [docs/configuration.md](docs/configuration.md).

## Documentation

- [Requirements](docs/requirements.md): scope and the source of truth for phase 1
- [Configuration](docs/configuration.md)
- [Configuration as code](docs/config-as-code.md)
- [Generic files](docs/formats/generic.md)
- [Vulnerability gate](docs/vulnerabilities.md)
- [Cleanup and retention](docs/cleanup.md)
- [REST API (OpenAPI)](api/openapi.yaml)
- [Architecture decision records](docs/adr/README.md)

## License

[Apache-2.0](LICENSE)
