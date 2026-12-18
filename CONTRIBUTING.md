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
make docs-serve        # the documentation site on :8000/stashyard/ (pip install --require-hashes -r requirements-docs.lock)
make release-snapshot  # dry-run the release with GoReleaser into dist/, without publishing or signing
make help     # every target
```

The quickest way to a running stack is `docker compose -f deploy/compose/docker-compose.yml up -d --build --wait`
(two nodes behind a load balancer on :8080, PostgreSQL and Azurite); see the [README](README.md).

## Tests

Every behavior change comes with tests in the layer that matches it (requirements §13):

| Layer | Where | Run with |
| --- | --- | --- |
| Static checks | gofmt, `go vet`, golangci-lint, license headers, image pins, tsc, ESLint, Prettier | `make check` |
| Known vulnerabilities | govulncheck for the Go module, pip-audit for the Python tooling (also nightly) | `make vulncheck`, `make pip-audit` |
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
these on every pull request that changes code, except the live upstream tests (below); the integration job also
requires 80% total coverage.

### Which CI jobs a pull request runs

The `Changes` job of `.github/workflows/ci.yml` decides, with `scripts/ci-changes.sh` (tested by
`scripts/ci-changes_test.sh`), from the files the pull request changes:

- **Documentation only** (`docs/**`, any `*.md`, `mkdocs.yml`, `docs/llms.txt` and `docs/llms-full.txt`): only the
  docs site, DCO and dependency review run; the code jobs report as skipped (the matrix jobs run with their steps
  skipped), so no required check stays pending. `docs/cli.md` and `docs/observability.md` count as code (Go tests
  read them), and so does everything under `terraform/` (the provider's docs and README are generated, and its job
  checks them). A rename counts its old path as well as its new one (`git diff --no-renames`), and a change that
  lists no path runs everything.
- **If the Changes job fails**, every job that depends on it runs and fails at its first step, rather than being
  skipped as if the change needed nothing. `scripts/check-ci-gating.py` (in the docs job) checks each job's
  conditions in each outcome.
- **Live upstreams** runs only on a pull request that changes code the live tests exercise, nightly with the full
  package list (`.github/workflows/nightly.yml`), and when CI is started by hand (workflow_dispatch). The paths:

  | Path | Why |
  | --- | --- |
  | `internal/remote/` | fetching from upstreams: single-flight, retries, rate limits, caching |
  | `internal/formats/**/*.go`, not `_test.go` | each format's handler serves its remotes and proxies and rewrites their metadata |
  | `internal/format/` | what every format's handler is built on: services, routing, remote wiring |
  | `internal/httpx/` | the HTTP helpers the handlers and the upstream clients share |
  | `internal/app/app.go` | how the node wires remotes, formats and the Artifactory API together |
  | `internal/config/` | the settings the live stack runs with, such as remote timeouts and rate-limit waits |
  | `internal/artifactory/` | the Artifactory-compatible API, used by the Gradle and Maven plugin tests |
  | `internal/vuln/` | the advisory feeds, fetched from their real sources for the vulnerable-package checks |
  | `test/live/` | the live tests and the recording proxy |
  | `deploy/compose/`, `Dockerfile` | the stack the job starts |
  | `scripts/ci-docker-mirror.sh` | how the job pulls its images |
  | `.github/workflows/ci.yml` | the job itself |
  | `.github/workflows/nightly.yml` | the nightly run of the same tests, with the full package list |
  | `go.mod`, `go.sum` | the dependencies, the HTTP clients among them |

A failed scheduled Nightly run opens an issue titled "Nightly CI run failed" (label `ci-failure`), or comments on
it while it is open, with a link to the run.

### Container images in tests and CI

The images that `test/clients`, `test/live`, `test/ha` and `.github/workflows` pull are pinned by digest, with the
tag kept alongside for readability: `node:22-bookworm-slim@sha256:<digest>`. `scripts/check-image-pins.sh` (`make
image-pins`, and the static checks in CI) fails on an image named by tag alone. A test that pulls a tag on purpose,
such as an image it fetches through Stashyard, marks the line with the comment `image-pin: tag`.

To bump an image, take the digest of its multi-arch index, not of one platform's manifest, so the pin works on
every architecture:

```sh
docker buildx imagetools inspect node:22-bookworm-slim --format '{{json .Manifest}}' | jq -r .digest
```

Without buildx, ask the registry: get an anonymous pull token (for Docker Hub,
`https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/node:pull`), then `HEAD
https://registry-1.docker.io/v2/library/node/manifests/22-bookworm-slim` with `Accept:
application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json`; the digest is
the `Docker-Content-Digest` header. Replace the digest after the `@` everywhere the image appears (`git grep
node:22-bookworm-slim@`), keep or update the tag in front of it, and run the client tests that use it.

## Known vulnerabilities in our dependencies

The Vulnerability scan workflow (`.github/workflows/vulncheck.yml`) runs on every pull request, on `main` and
nightly, so a new advisory against a dependency we already use fails the nightly run without any code change:

- **govulncheck** (`make vulncheck`) checks the Go module against the [Go vulnerability database](https://vuln.go.dev)
  and fails on a vulnerability our code reaches, that is a vulnerable function the call graph shows we call.
  Vulnerabilities only in packages we import or modules we require are listed but do not fail. The govulncheck
  version is pinned in the `Makefile`; the go command checks it against the Go checksum database.
- **pip-audit** (`make pip-audit`) checks the Python tooling: `requirements-docs.lock` (the docs site) and
  `requirements-audit.txt` (pip-audit itself), both pinned with hashes. Every vulnerability it
  reports fails. Install it with `pip install --require-hashes -r requirements-audit.txt`; that file pins every
  package with its hashes and is generated from `requirements-audit.in` by `make pip-audit-lock`.

Both need Python 3.11 or later for `scripts/vuln-gate.py`, which reads the reports and the exceptions; it rejects
a report from a scan that did not finish. Its tests (`python3 scripts/vuln-gate_test.py`, fixtures in
`scripts/testdata/vuln-gate`) run in the workflow before the scans.

When a scan fails, update the dependency (`go get <module>@<fixed version> && go mod tidy`, or raise the pin) in
the same pull request, or in a new one when the nightly run found it. Only when no fixed version exists yet, or
updating needs more than a small, safe change, add an exception to `.github/vuln-exceptions.toml`:

```toml
[[exception]]
id = "GO-2026-0000"            # the id the scan prints, or one of its aliases (CVE, GHSA, PYSEC)
tool = "govulncheck"           # govulncheck or pip-audit
reason = "Why it does not affect Stashyard, or what mitigates it, and what we wait for."
reviewer = "@example-reviewer" # a maintainer other than the author, who reviewed the reason
expires = 2027-01-31           # a TOML date, at most 90 days after the review (this one is an example)
```

Every key is required, `tool` must name the scan that reports the id, and the exception is reviewed in its own pull request like code (`.github/CODEOWNERS`). An
expired exception fails the scan even when it no longer matches anything, so it is either reviewed again and
extended, or removed. Remove an exception as soon as the scan says it matched nothing. Never dismiss or silence a
scan any other way.

Before each release and after a large new feature, maintainers red-team a local instance with the project skill in
`.claude/skills/red-team/SKILL.md`. Its findings stay private until fixed, as [SECURITY.md](SECURITY.md) describes.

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
- live packages in `test/live/packages.json` for the live upstream tests. Where the format's upstream publishes one
  checksum per package, its pull-request packages pin it (`sha1`, `sha256`, `sha512`, `md5` or `h1`, whichever
  the format compares): pull-request runs compare with the pin instead of asking the upstream (which rate-limits
  the CI runners), and the nightly full set checks that the upstream still publishes it. Write or refresh the pins
  with `go test -tags live -count=1 -run TestPins ./test/live -update` (no stack needed; Docker for apt and rpm,
  whose keyrings come from images), then check them against the artifacts' bytes;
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

### Portal forms

Every form in the portal is a `<Form>` and every submit button a `<Submit>`, from
[`web/src/form.tsx`](web/src/form.tsx); a unit test (`web/src/form.test.tsx`) fails on a `<form>`, a
`type="submit"` button, a `<button>` without a `type`, or `noValidate` anywhere else. That way a missing or invalid field never fails silently, on a
phone or a desktop:

- **Checked in JavaScript on submit**, never by the browser's own bubbles, which phones show unreliably. Put the
  constraints on the control: `required`, `type="url"` or `"email"`, `pattern`, `min` and `max`, `minLength`, and
  `validate="duration" | "age" | "size" | "http-url"` on a `TextField` for the server's formats. Give a specific
  message where the default is vague: `requiredMessage="Upstream URL is required for a remote repository."`,
  `invalidMessage` for a pattern. Rules across fields go in the form's `validate()`, keyed by the control's `name`.
- **Shown where the person is looking**: under the field (red border, `aria-invalid`, the message linked with
  `aria-describedby`; use `Field`, `TextField`, `SelectField` or `Check`, which do it), and in a summary at the top
  that links to each field. The first field in error gets focus and scrolls into view; each error clears as soon as
  it is fixed, also from another field (typing the new password again, ticking an action), so a rule in
  `validate()` must hold whichever field changes.
- **Server errors**: the API names the field a client error is about in its error body (`"field": "remote.url"`;
  `httpx.WithField` in Go, or an `ErrorField` method). Give the control that `name` and the message shows under it.
  Otherwise the message shows in the summary and next to the submit button. Throw a `FormError` from `onSubmit`
  for a check that needs the server (a name already taken).
- **Feedback**: `onSubmit` returns the request's promise; `<Submit>` is disabled and shows its `busyLabel`
  ("Saving…") until it settles. Then the page navigates, or a `<SubmitStatus>` next to the button says what
  happened. A failed action outside a form (a Delete button) shows an `<ActionError>` next to it. Destructive
  actions keep their confirmation.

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
