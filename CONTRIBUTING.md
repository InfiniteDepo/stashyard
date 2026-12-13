# Contributing to Stashyard

Thank you for helping. Stashyard is Apache-2.0 and every feature is in the open source build, so contributions of
any size are welcome: a typo fix, a test, a new package format. Please read the
[code of conduct](CODE_OF_CONDUCT.md) first, and report security problems privately as [SECURITY.md](SECURITY.md)
describes, never in a public issue.

## Set up

You need:

- Go, the version in `go.mod`
- Node.js 22, for the web portal
- Docker, for the integration, HA, client and browser tests
- [golangci-lint](https://golangci-lint.run/) v2, for `make lint`

Or open the repository in a dev container or GitHub Codespaces (`.devcontainer/`), which has all of these.

```sh
make build    # bin/stashyard, with the portal built in
make run      # build and run one node on :8080 (needs PostgreSQL: see docs/configuration.md)
make dev      # hot reload: the node on :8080 rebuilt and restarted on Go changes, the portal's dev server on :5173
make docs-serve        # the documentation site on :8000 (pip install --require-hashes -r requirements-docs.lock)
make release-snapshot  # dry-run the release with GoReleaser into dist/, without publishing or signing
make help     # every target
```

The quickest way to a running stack is `docker compose -f deploy/compose/docker-compose.yml up -d --build --wait`
(two nodes behind a load balancer on :8080, PostgreSQL and Azurite); see the [README](README.md).

## Tests

Every behavior change comes with tests in the layer that matches it (requirements §13):

| Layer | Where | Run with |
| --- | --- | --- |
| Static checks | gofmt, `go vet`, golangci-lint, license headers, tsc, ESLint, Prettier | `make check` |
| Unit tests | `*_test.go` next to the code; `web/src/**/*.test.ts(x)` (Vitest) | `make test`, `make web-check` |
| Integration | the same Go tests with PostgreSQL, Garage (S3), Azurite, OpenLDAP and Mailpit in containers | `make test-integration` |
| Behavior (BDD) | Gherkin features in `test/bdd/features`, run by Godog in the Go tests | `make test-integration` |
| Authorization matrix | every route and every `api/openapi.yaml` operation needs a row in `internal/app/authmatrix_test.go` | `make test-integration` |
| Real clients | `test/clients/<format>.sh` and the OCI conformance suite, against the compose stack; remotes proxy seeded local upstreams, or the public registries with `STASHYARD_CLIENT_UPSTREAM=live` (nightly) | `make compose-up test-registry` |
| Live upstreams | `test/live/packages.json`, through a recording proxy | `make live-up test-live` |
| HA | `test/ha`, two nodes on the compose stack | `make compose-up test-ha` |
| Browser | Playwright in `web/e2e`, with Keycloak for OIDC and SAML | `make e2e` |
| Helm | `helm lint`, chart-testing and a smoke test on kind | `make test-k8s`; `ct lint` and `ct install --config deploy/helm/ct.yaml` |
| Fuzzing | `Fuzz*` functions in `fuzz_test.go` files | `make fuzz` |
| Performance | load, memory and benchmarks | `make perf`, `make bench` |

Integration tests skip when their service is not configured, so `make test` works without Docker. CI runs all of
these on every pull request; the integration job also requires 80% total coverage.

## Adding a package format

Each format is a package under `internal/formats/<name>` that implements `format.Format`
([ADR 0007](docs/adr/0007-format-module-interface.md)) and registers in `internal/formats/all/all.go`. It also
implements `format.Snippeter` (Set me up), `format.Uploader` (the portal's Upload tab) and `format.Ecosystemer`,
and registers its package URL types and OSV ecosystems (version ordering, pre-releases, default feed and its
priority) with `vuln.RegisterPURLType` and `vuln.RegisterEcosystem` in an `init` function, plus
`vuln.RegisterVersionOrder` for package URL types OSV has no ecosystem for, so cleanup can rank their versions; `TestEveryFormatRegistersEverything`
fails when one is missing. Nothing outside the package lists formats. It ships:

- `docs/formats/<name>.md`, with the "set me up" snippets for its clients;
- unit tests with a fake upstream (`test/fakeupstream` serves the protocols the remote tests need);
- a real-client script `test/clients/<name>.sh` wired into `make test-registry`, the CI job and the nightly
  `clients-live` matrix, with its remote built by `remote_of` from `test/clients/upstream.sh`. What only a live
  upstream can show stays in the live run, and the script says so: Terraform providers through a remote (Terraform
  cannot name a provider on the fake upstream's host:port), the Go checksum database, Composer's GitHub archives;
- live packages in `test/live/packages.json` for the live upstream tests;
- a row per new route in the authorization matrix, and fuzz targets for any parser it adds.

## Coding style

- Go: `gofmt`, golangci-lint clean (`.golangci.yml`); prefer the standard library, and justify a new dependency in
  one line in the pull request. Error strings are not capitalized. Write a gosec suppression as
  `//nolint:gosec // G###: reason`.
- TypeScript: Prettier and ESLint clean; the portal must stay accessible (WCAG 2.1 AA) and work on phones.
- Every new `.go`, `.sh`, `.ts`, `.tsx` and `.js` file starts with `SPDX-License-Identifier: Apache-2.0`
  (`make license-check`). Shell scripts are executable.
- Public repository hygiene: no real IP addresses, host names, domains, user names, email addresses, organization
  names, tokens or keys, in code, tests, docs or commit messages. Use `192.0.2.x`, `registry.example.org`,
  `owner@example.com` and `example-org/example-repo`.
- Architectural decisions go in [docs/adr](docs/adr/README.md) as short ADRs.

## Commits and pull requests

Every commit must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/):
add `-s` to `git commit`, which adds a line like

```text
Signed-off-by: Your Name <owner@example.com>
```

with the name and email of your git configuration. It states that you wrote the change or have the right to
submit it under the project's license. A CI check fails the pull request if any commit lacks it; fix that with
`git rebase --signoff main` and a force push.

Write commit subjects as [conventional commits](https://www.conventionalcommits.org/) (`feat(npm): ...`,
`fix: ...`, `docs: ...`): the release changelog is built from them. Keep pull requests small and reviewable.

Pull request checklist (also in the pull request template):

- [ ] Tests in the matching layer, and `make check` passes
- [ ] Docs updated (`docs/`, `api/openapi.yaml` for API changes)
- [ ] Every commit signed off
- [ ] No personal or identifying data
