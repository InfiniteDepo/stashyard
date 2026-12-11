# Stashyard

Stashyard is a fully open source (Apache-2.0) universal artifact repository: it caches external registries, hosts
your own packages, scans everything, blocks and reports vulnerable artifacts, and scales horizontally from one node
to many. Every feature is in the open source build: high availability, SSO, RBAC, vulnerability blocking and
cleanup policies included. There is no paid tier.

> **Status:** early development. Nothing is usable yet.

## Planned features

- Remote (caching proxy), local (hosted) and virtual (aggregated) repositories for every format
- Docker/OCI, npm, Maven, Gradle, PyPI, RubyGems, Go modules, NuGet, Cargo, Helm, apt, apk, RPM, Conda, Composer,
  Terraform, Conan, CocoaPods, Pub, Swift, CRAN, Hugging Face, Git LFS, Ansible Galaxy, Vagrant and generic files
- Vulnerability gate (OSV + Trivy) with exceptions, reports and SBOMs
- OIDC, SAML, LDAP and local login; groups; permission targets; self-service expiring API keys; keyless CI
- Stateless nodes on PostgreSQL plus Azure Blob, S3-compatible or filesystem storage
- Per-path cleanup and retention with dry-run and restore
- Helm chart, container image, docker compose and systemd deployments

## Development

Requires Go (the version in `go.mod`) and, for `make lint`, [golangci-lint](https://golangci-lint.run/) v2.

```sh
make build     # bin/stashyard
make test      # unit tests with the race detector
make check     # vet, lint, license headers and tests, as CI runs them
make run       # start a node on :8080
curl localhost:8080/healthz
```

A node reads an optional YAML file (`stashyard serve -config stashyard.yaml` or `STASHYARD_CONFIG`) and
environment variables, which take precedence:

```yaml
server:
  listen: ":8080"            # STASHYARD_LISTEN
  shutdownTimeout: 30s       # STASHYARD_SHUTDOWN_TIMEOUT
  readHeaderTimeout: 10s     # STASHYARD_READ_HEADER_TIMEOUT
log:
  level: info                # STASHYARD_LOG_LEVEL: debug, info, warn, error
  format: json               # STASHYARD_LOG_FORMAT: json, text
```

## Documentation

- [Requirements](docs/requirements.md): scope and the source of truth for phase 1
- [Architecture decision records](docs/adr/README.md)

## License

[Apache-2.0](LICENSE)
