# Stashyard: requirements

Stashyard is a fully open source (Apache-2.0) universal artifact repository: an alternative to JFrog Artifactory
Pro/Enterprise and Sonatype Nexus Pro in which **every** feature is free and open, including high availability,
SSO and vulnerability blocking. It caches external registries, hosts your own packages, scans everything,
blocks and reports vulnerable artifacts, and scales horizontally from one node to many.

Repository: `InfiniteDepo/stashyard` (public). This document is the source of truth for scope; put it in the repo as
`docs/requirements.md` and keep it current. Architectural decisions go in `docs/adr/` as short ADRs.

---

## 1. Principles

1. **Everything open.** No paid tier, no feature flags held back. HA, SSO, RBAC, scanning and policies are all in
   the open source build.
2. **Robust first.** Correctness and durability beat features. No lost uploads, no half-written artifacts, no
   silent corruption (every blob is verified by sha256).
3. **Stateless nodes.** All state lives in PostgreSQL and the object store. Any node can serve any request and be
   killed at any time.
4. **Secure by default.** Vulnerability gate on by default, least privilege, no plaintext secrets, no telemetry.
5. **Easy to contribute to.** One command to build, one to test, one to run locally. Clear module boundaries so a
   new package format can be added without touching the core.
6. **Public repository hygiene.** No personal or identifying data anywhere in the repo or its history: no real IPs,
   hostnames, domains, usernames, emails, org names, tokens or keys. Use placeholders (`192.0.2.x`,
   `registry.example.org`, `owner@example.com`, `example-org/example-repo`).

## 2. Tech stack

- **Backend: Go** (latest stable). Reasons: the container ecosystem is Go (OCI distribution, go-containerregistry,
  Trivy as a library), mature OIDC/SAML libraries, mature Azure/AWS SDKs, large contributor pool. One static binary.
- **Database: PostgreSQL 16+** via `pgx`; migrations in the repo (e.g. `golang-migrate` or `goose`), run under an
  advisory lock so rolling upgrades are safe.
- **Object storage:** Azure Blob, S3-compatible (AWS S3, MinIO, Garage, Ceph RGW) and local filesystem behind
  one storage interface. Azurite is used in tests to exercise the Azure Blob path.
- **Web portal: TypeScript + React + Vite**, built into the Go binary (embedded static files). Accessible
  (WCAG 2.1 AA), works on phones, light and dark theme.
- **Scanning:** Trivy (as a Go library or a managed sidecar) plus an OSV database index in Postgres.
- New dependencies need a one-line justification in the PR; prefer the standard library.

## 3. Repository model (like Artifactory)

Every format supports three repository kinds:

| Kind | What it does |
| --- | --- |
| **Remote** | Proxies and caches one upstream registry. First request downloads and stores; later requests are served from cache. Configurable metadata TTL, offline mode, upstream credentials, include/exclude patterns. |
| **Local** | You publish to it (push, deploy, upload). Supports overwrite rules, immutable tags/versions option, retention and cleanup policies. |
| **Virtual** | One URL over an ordered list of local and remote repositories of the same format; a configurable default deploy target. |

### 3.1 Cleanup and retention (every local repository, and remote caches)

Each local repository has its own time-based self-cleanup, configured in the portal and the API:

- **Rules per folder/path:** an ordered list of path patterns inside the repository (e.g. `snapshots/**`,
  `feature/*/**`, `com/example/app/**`, Docker `dev/*` tags) each set to either **clean up** or **keep forever**.
  The first matching rule wins; a repository-level default applies to paths no rule matches.
- **Clean-up criteria per rule** (combinable): age since upload, time since last download, keep the newest N
  versions per package or tag, maximum total size, and pre-release/SNAPSHOT only. Docker rules work on tags and
  untagged manifests.
- **Always protected:** anything under a keep-forever rule, artifacts referenced by a virtual repository release or
  another kept artifact (e.g. image layers shared with a kept tag), artifacts with a legal hold flag, and the
  newest version of every package unless a rule explicitly allows deleting it.
- **Schedule:** per repository (e.g. daily at a set time), run by any node through the job queue, one run per
  repository at a time cluster-wide.
- **Safety:** a dry-run preview in the portal listing exactly what the next run would delete and how much space it
  frees; optional soft delete to a trash area with a configurable retention (e.g. 14 days) and restore; deletes
  are audited with the rule that caused them; blobs are reclaimed by the garbage collector only when no artifact
  references them.
- **Docker/OCI cleanup works on tags, never on layers directly.** Image names act as folders
  (`team/app/feature-x:1.2`), so path rules match image names and tag patterns. Deleting a tag removes only that
  tag; a manifest is deleted when no tag, image index or kept referrer points at it; a layer (blob) is deleted only
  when no remaining manifest in any repository references it (reference counts in Postgres, mark-and-sweep check
  before delete, grace period of at least 24 hours so in-progress pushes are safe). Multi-arch indexes keep their
  child manifests; signatures, SBOMs and attestations (referrers) are removed with their subject. Keep-forever
  tags protect every manifest and layer they reach. The dry-run reports space freed as the size of layers unique
  to the tags being deleted, since shared layers free nothing.
- Remote repositories get the same mechanism for their cache (e.g. evict files not downloaded for 90 days),
  with "keep forever" paths too.
- Tested in every layer: unit tests for rule matching, integration tests for each criterion, BDD scenarios
  ("snapshots older than 30 days are removed, releases are kept forever"), an HA test with two nodes running the
  schedule at once, and a Playwright test that sets up rules, previews, runs and restores.

Remote repository upstreams must include at least: Docker Hub, Microsoft MCR, Azure Container Registry (ACR, with
service principal / workload identity auth), Amazon ECR (IAM keys or role, token auto-refresh), GitHub ghcr.io,
quay.io, npmjs.org, Maven Central, Google Maven, Gradle Plugin Portal, pypi.org, rubygems.org, and any
generic HTTPS host.

## 4. Package formats (all in phase 1)

Every format below ships in phase 1, each with remote, local and virtual repositories, real-client tests and a
setup page. Nothing is deferred to a later phase; the order below is only the build order inside phase 1, so the
shared core is proven on the first formats before the rest are added in parallel.

1. **Core first:** storage, Postgres model, HA, auth, permissions, scanning, portal shell, and the generic format.
2. **Docker / OCI** (Distribution spec v1.1: pull, push, chunked/resumable upload, cross-repo mount, referrers
   API, multi-arch indexes; Helm OCI charts work through this), **npm** (install, publish, dist-tags, scopes,
   `npm ci` with lockfiles, audit endpoint), **Maven** (deploy, resolve, `maven-metadata.xml`, SNAPSHOT/release
   policies, checksums), **Gradle** (Maven layout, Plugin Portal, `.module` metadata).
3. **PyPI** (simple API PEP 503/691, JSON API, twine upload), **RubyGems** (+ Bundler compact index),
   **Go modules** (GOPROXY + sumdb proxy), **NuGet v3**, **Cargo** (sparse index), **Helm** (classic index).
4. **Debian/Ubuntu apt**, **Alpine apk**, **RPM/YUM/DNF**, **Conda**, **Composer**, **Terraform** (providers and
   modules registry protocol), **Conan v2**, **CocoaPods**, **Pub**, **Swift** (package registry), **CRAN**,
   **Hugging Face** (models and datasets), **Git LFS**, **Ansible Galaxy**, **Puppet Forge**, **Chef Supermarket**, **Bazel modules** (Bzlmod registry),
   **Vagrant**.

Phase 1 is complete only when every format above passes its real-client and live-upstream cache tests (section 13).

Each format lives in its own package (`internal/formats/<name>`) implementing a common interface (routes, metadata
handling, path layout, coordinates for scanning). Adding a format must not require changes outside its package
plus one registration line. A `docs/formats/<name>.md` page documents client setup for each.

## 5. High availability and horizontal scaling

- 1..N identical nodes behind any HTTP load balancer, no sticky sessions.
- **PostgreSQL is the single source of truth.** An upload through node A is downloadable through node B as soon as
  the upload request returns success:
  1. bytes stream to the object store under a temporary key while sha256 is computed;
  2. the blob is moved to its content-addressed key;
  3. artifact rows are inserted in one transaction; commit = visible everywhere;
  4. `LISTEN/NOTIFY` tells every node to invalidate cached metadata (npm packument, maven-metadata, tag lists).
- A node that missed notifications (restart, network blip) starts or resyncs with empty caches; correctness never
  depends on notifications, only freshness.
- **Single-flight remote downloads across the cluster:** two nodes asked for the same uncached remote file download
  it once (Postgres advisory lock keyed by coordinates/digest); the waiter streams the stored result.
- Background jobs (scans, DB refreshes, cleanup, re-checks) run from a Postgres job queue
  (`FOR UPDATE SKIP LOCKED`); any node can run any job; leader-only tasks use advisory locks.
- Content-addressed, deduplicated blob storage with reference counting and safe garbage collection (mark-and-sweep
  with a grace period so in-flight uploads are never collected).
- Optional per-node local disk cache (LRU, size-capped) in front of the object store for hot blobs.
- Upstream downloads: retries with backoff, HTTP range resume, per-upstream timeouts and stall detection.
- Graceful shutdown: drain in-flight requests, finish or release jobs.

## 6. Vulnerability gate

- Sources: **OSV** (per-ecosystem bulk exports, refreshed hourly into Postgres) and **Trivy DB** (images, OS
  packages, language packages). Results are merged and deduplicated by advisory ID/alias.
- Checks:
  - by coordinates (ecosystem, name, version) for every package download, in milliseconds;
  - content scan with Trivy for every container image (before its manifest is first served) and optionally for
    package archives (vendored code, bundled binaries).
- **Policy (configurable globally and per repository):**
  - block downloads of artifacts with **critical or high** vulnerabilities;
  - option: only count vulnerabilities that have a fixed version (default for remote repos), or count all;
  - modes: `block`, `report-only`, `off`;
  - license policy (allow/deny SPDX IDs) and "minimum age" (block versions published less than N hours ago,
    a supply-chain safeguard) as optional rules.
- **Re-evaluation:** after each DB refresh, all stored artifacts are re-checked. Newly vulnerable versions become
  blocked even if already cached or uploaded.
- Blocked responses: HTTP 403 with a clear message the client shows (CVE IDs, severity, fixed version, link to the
  portal page, how to request an exception).
- **Exceptions:** per package/image, version range or digest, accepted CVE IDs, reason, approver, expiry date.
  Only users with the exception permission can grant them. All audited.
- Reports: per repository and per artifact (CVE list, severity, fix versions), SBOM download (CycloneDX and SPDX),
  CSV/JSON export, and a dashboard of blocked requests over time.
- Air-gapped mode: vulnerability databases can be imported from a file.

## 7. Authentication and authorization

- **Login:** OpenID Connect / OAuth 2.0 (Entra ID, GitHub, Google, Okta, Keycloak, any OIDC provider), SAML 2.0
  SSO, LDAP/Active Directory, and local users (for small installs and the bootstrap admin). Optional SCIM 2.0 for
  user/group provisioning (phase 2).
- **Tokens:** scoped, expiring API tokens and access tokens for CI and package clients (Docker login, npm
  `_authToken`, Maven/Gradle credentials, pip). Token hashes only are stored.
- **Groups:** local groups plus automatic mapping of OIDC/SAML/LDAP group claims to groups.
- **Permissions (permission targets, like Artifactory):** a set of repositories (names or patterns, optionally path
  patterns) + users/groups + actions: `read`, `annotate`, `deploy` (write), `delete`, `manage`, `scan-exception`.
  Anonymous read can be enabled per repository.
- Admin role for global settings. Every permission check is enforced in the API layer, never only in the UI.
- Sessions work on any node (signed tokens validated against Postgres for revocation).
- Audit log of logins, permission changes, uploads, deletes, exceptions and config changes; exportable.

### 7.1 Admin tools

Admins control everything from four equivalent places, all backed by the same REST API and permission checks:

- **Web portal** (section 8): users, groups, permission targets, repositories, policies, tokens, system settings.
- **CLI** (`stashyard admin ...`) for scripting and break-glass access.
- **REST API** with OpenAPI spec, for automation.
- **Config as code:** a declarative YAML file (repositories, groups, permission targets, policies) that can be
  applied at startup or with `stashyard apply`, and a Terraform provider later.

Configuring access:

- Create groups in the portal, or let them come from SSO: OIDC/SAML group claims and LDAP groups map to Stashyard
  groups automatically at each login (SCIM provisioning in addition).
- Create permission targets: choose repositories (names or patterns, optional path patterns), then add users
  and groups with actions such as Read or Read + Deploy. A "what can this user do" view shows the effective
  permissions of any user and why (which group and target grant it).
- Disable a user: all their sessions and tokens stop working immediately on every node.
- Admins can list, filter and revoke any token in the system and see when each was last used and from which IP.

### 7.2 Self-service API keys for users

- Every signed-in user can create their own API keys on a "My tokens" page (and with `stashyard login` in the CLI),
  without admin help.
- A key can never do more than its owner can; it can be narrowed further to selected repositories and to
  read-only. The secret is shown once, then only a hash is stored.
- **Expiry:** the user picks an expiry up to the admin-set maximum. Defaults: 1 year maximum and 90 days default,
  both configurable globally and per group; admins may forbid non-expiring keys (default: forbidden). Expired keys
  stop working automatically. Users get portal and email reminders 30 and 7 days before expiry and can rotate a key
  in one click.
- A key stops working when its owner is disabled, removed from SSO, or loses the permission it relied on.
- **"Set me up" page** per repository generates ready-to-paste client config with the user's key, for every format:
  `.npmrc` (`_authToken`), `docker login <host>`, `nuget.config` / `dotnet nuget add source`, Maven
  `settings.xml`, Gradle `gradle.properties`, `pip.conf` / uv, `.gemrc` / Bundler, `GOPROXY`/`.netrc`, Cargo
  `credentials.toml`, Helm, Composer `auth.json`, Terraform `credentials`, and the rest.
- **Service accounts** for CI and servers: owned by a group, with their own keys and the same expiry policy.
- **Keyless CI:** GitHub Actions, Azure DevOps and other OIDC-capable CI can exchange their OIDC token for a
  short-lived Stashyard token (trust rules per repository/branch), so pipelines need no stored secrets.
- Every key creation, use pattern change, rotation and revocation is in the audit log.

## 8. Web portal

- Repositories: create/edit/delete remote, local and virtual repos for every format, with a "set me up" page
  showing client configuration snippets.
- Browse: tree and search across repos, package/version pages with metadata, size, downloads, scan results,
  SBOM, who uploaded it and when.
- Users, groups, permission targets: create, edit, assign read or read-write (deploy) and other actions.
- Security: blocked artifacts, exceptions (request, approve, expire), policy settings, DB refresh status.
- System: node list with health and version, storage usage, job queue, cleanup policies, audit log.
- Cleanup rules per repository: folder/path rules (clean up or keep forever), criteria, schedule, dry-run
  preview, trash and restore.
- Upload UI for local repos (generic files and supported formats).
- Everything the portal does goes through the public REST API (OpenAPI 3 spec in the repo, generated docs).

## 9. API and CLI

- REST API with an OpenAPI 3 spec, versioned (`/api/v1`).
- A small CLI (`stashyard`) for admin tasks: repos, users, groups, permissions, tokens, import/export.
- Terraform provider and Artifactory-compatible API subset are later goals, not phase 1.

## 10. Deployment

- One container image (multi-arch amd64/arm64, distroless or minimal base, non-root) and static binaries for
  Linux (and macOS/Windows for development).
- **Kubernetes / AKS:** official Helm chart: Deployment with HPA, PodDisruptionBudget, readiness/liveness/startup
  probes, workload identity for Azure Blob and Azure Database for PostgreSQL, Ingress or LoadBalancer Service,
  external Postgres and object store, optional bundled Postgres/MinIO for evaluation only.
- **VMs (Azure VMs, Proxmox, bare metal):** systemd unit and install docs; any load balancer in front.
- **Local evaluation:** `docker compose up` with Postgres, Azurite or MinIO, two nodes and a load balancer.
- Config from a YAML file and environment variables; secrets from env, files, Kubernetes secrets or Azure Key
  Vault. Upstream credentials stored encrypted (envelope encryption with a configurable key).
- Zero-downtime rolling upgrades between minor versions.
- **Proof of concept target:** a Proxmox VE host with separate guests for Postgres, two app nodes and a load
  balancer, before an Azure (AKS or VM) deployment. The docs must cover both.

## 11. Observability

- Structured JSON logs; Prometheus metrics (`/metrics`): requests by repo/format/status, cache hit ratio, upstream
  latency/retries/failures, blocked downloads, scan durations, job queue depth, storage usage.
- OpenTelemetry traces (optional).
- Health endpoints: `/healthz` (liveness), `/readyz` (DB and storage reachable).
- Example Grafana dashboard JSON in the repo.

## 12. Performance targets (phase 1, to be measured in CI benchmarks)

- Cache hit for a blob streams at network speed with constant memory (no buffering whole files in RAM).
- p99 metadata request on a cache hit < 50 ms on a small node.
- Handles 100+ concurrent clients pulling images per node with 2 vCPU / 4 GB RAM.
- Uploads of multi-GB layers work (chunked, resumable).
- Upload overhead for a file up to 1 MiB: p99 < 100 ms on a 2-CPU node for a generic PUT, an npm publish, a Maven
  deploy, an OCI blob and an OCI manifest (`TestPerfServerPaths/uploads`; measured p99 35, 57, 37, 13 and 36 ms).
- Folder listing and storage info (portal tree, `/artifactory/api/storage` folder info, `?list`, file info): p99
  < 100 ms for a 1,000-file folder in a 1M-file repository (`TestPerfServerPaths/listings`; measured p99 6.8,
  6.3, 14.0 and 0.6 ms).
- Search (the portal search; the quick searches by name, property, checksum and GAVC): p99 < 300 ms on 1M
  artifacts, also for names matching every file (`*`, `*.bin`) in AQL and the artifact search
  (`TestPerfServerPaths/searches`; measured p99 13.7, 25.6, 3.9, 4.1 and 4.5 ms; broad names 13–39 ms).
- Artifactory-compatible ping, repository list, and file GET and HEAD: within the 50 ms cache-hit p99
  (`TestPerfServerPaths/artifactory_cache_hits`; measured p99 0.34, 0.28, 0.88 and 0.29 ms).
- A repository the caller may not read answers like a missing one, in the same time within noise (ADR 0020):
  the median of paired differences is at most 10 µs or a twentieth of the answer
  (`TestPerfServerPaths/hidden_equals_missing`; measured 0 µs).
- Portal pages (sign-in, repositories, a 1,000-file folder, an artifact, a search) on 100,000 files: p95 of 20
  cold loads within `web/perf/budget.json`, on desktop content visible and LCP 150–250 ms, blocking time 50 ms, and
  at most 140,000 bytes of script and 8,000 of style sheets transferred; on a throttled phone (4x CPU, slow 4G),
  LCP ≤ 2.5 s and blocking time ≤ 200 ms (`test/perf/portal.sh`; measured on desktop p95 54–111 ms, on the phone
  LCP 1.24–1.49 s). The nightly run enforces every one of these bounds. Pull requests and pushes to main are
  measured against the target branch on the same runner, page loads interleaved: there a time fails when its p95 is
  more than 15% plus 10 ms slower than the target's, and the bytes fail over their bounds; the time bounds are
  shown, unchanged, and enforced nightly.
- Measured values are from the 1M-file run; pull requests run the same checks on 100,000 files, the nightly run on
  1M. How each target is measured: docs/performance.md.
- Known gap: an npm remote's cached packument is re-parsed per request (docs/formats/npm.md).
- High availability (docs/ha.md, "Recovery targets"): a node killed behind the load balancer fails fewer than 1% of
  requests and service is back to normal within 5 s (measured 0 failed of about 7,700, normal at once); after a
  database failover writes resume within 30 s of the promotion (measured 0.35–1.4 s) and, with the old primary
  fenced, reads keep working throughout (0 of about 900 failed); a rolling upgrade fails no request (0 of about
  7,200); between two sites the p99 time for an upload to appear at the other is within 4 × peerTimeout +
  pullInterval (measured 329 ms against 20.2 s).

## 13. Testing and CI (GitHub Actions)

All checks run on GitHub-hosted runners on every PR and on `main`. A PR can merge only when every required check is
green. Two kinds of tests sit side by side:

- **Hermetic tests** use in-repo fake upstreams (same protocols and auth flows as the real ones) and need no
  secrets, so every fork runs them and failures are never caused by the internet.
- **Live upstream tests** download real packages from the real public registries through Stashyard and prove
  they are cached correctly (layer 6). Public registries need no secrets, so these run on every PR too; tests
  against private registries (ACR, ECR) need credentials and run on `main` and nightly in the main repository
  only, skipped on forks.

Required layers:

1. **Build and static checks:** `go build`, `go vet`, `golangci-lint`, `gofmt`; frontend `tsc`, ESLint, Prettier;
   license header check; `govulncheck`; dependency review; CodeQL.
2. **Unit tests:** Go `go test -race` with coverage reporting (target ≥ 80% for core packages); frontend Vitest.
3. **Integration tests:** real Postgres, Azurite and MinIO or Garage in containers (Testcontainers or service containers),
   storage driver conformance suite run against every backend, migrations up/down.
4. **Behavior tests (BDD):** Gherkin feature files (Godog) describing user-visible behavior, e.g. "a vulnerable npm
   version is blocked", "an upload on node A is downloadable on node B", "a reader cannot deploy".
5. **Real client conformance tests, for every format:** the format's real clients (`docker`/`podman`/`oras`,
   `npm`/`pnpm`/`yarn`, `mvn`, `gradle`, `pip`/`uv`/`twine`, `gem`/`bundler`, `go`, `dotnet`/`nuget`, `cargo`, `helm`,
   `apt`, `apk`, `dnf`, `conda`, `composer`, `terraform`, `conan`, `pod`, `dart pub`, `swift`, R, `mix`/`rebar3`, `huggingface-cli`,
   `git lfs`, `ansible-galaxy`, `puppet module install`/`r10k`, `berks`/`knife`, `bazel`, `vagrant`, `curl`) push/publish and pull/resolve through local, remote (fake
   upstream) and virtual repos. The OCI distribution-spec conformance suite must pass.
6. **Live upstream download and cache tests, for every format:** a checked-in list of real packages per format
   (small and large, popular and obscure, with native binaries, scoped/namespaced, multi-arch images, packages
   with many dependencies), installed with the real client through a remote and a virtual repository. Each test
   asserts:
   - the install succeeds and the files are byte-identical to upstream (checksums and signatures where the
     format has them: npm `integrity`, Maven `.sha1/.sha256`, PyPI hashes, OCI digests, Go sumdb, apt `Release`
     signatures, etc.);
   - the artifact and its metadata are now stored (rows in Postgres, blob in the object store);
   - a second install from a clean client is served **entirely from cache**: run it with upstream access cut off
     (egress blocked to the registry, or the remote set offline) and it must still succeed;
   - the upstream was contacted once per file even when 10 clients ask at once through two nodes
     (counted through a recording proxy between Stashyard and the internet);
   - metadata refresh works: after the TTL a new upstream version becomes visible;
   - a known-vulnerable version (fixtures per ecosystem, e.g. an old `lodash`, `log4j-core` 2.14.1, an old
     `requests`) is blocked with a 403 that names the CVE, and a fixed version passes.
   Docker Hub pulls stay few and small to respect its anonymous rate limits; images come from mcr and ghcr where
   possible. A nightly job runs the full, larger package list.
7. **Multi-node HA tests:** docker compose with 2+ nodes, a load balancer, Postgres and Azurite: read-after-write
   across nodes, concurrent single-flight downloads, node killed mid-upload/mid-download, rolling upgrade from the
   previous release, DB failover reconnect.
8. **End-to-end browser tests:** Playwright against the portal on the compose stack: login (local + a fake OIDC
   provider and a test SAML IdP such as Keycloak in a container), create repos, users, groups, permissions,
   upload, browse, see a blocked artifact, grant an exception. Screenshots and traces kept as artifacts on failure.
9. **Helm chart tests:** `helm lint`, chart-testing, install on a `kind` cluster, run a smoke test.
10. **Security tests:** fuzzing of parsers (Go native fuzzing, short run on PRs, longer nightly), auth/permission
   matrix tests for every endpoint, container image scan of our own image.
11. **Performance smoke:** a short benchmark run on PRs that fails on large regressions; full benchmarks nightly.

Releases: semantic versioning, tags `v*`, changelog from conventional commits, GoReleaser for binaries, signed
container images and binaries (cosign keyless), SBOMs attached, SLSA provenance.

## 14. Contributor experience

- `README.md`: what it is, a 5-minute quick start (`docker compose up`), feature matrix, links.
- `CONTRIBUTING.md`: setup, `make build`, `make test`, `make e2e`, `make dev` (hot reload backend + portal),
  coding style, how to add a format, how to write each test layer, PR checklist.
- Dev container / Codespaces config so contributors start with one click.
- `CODE_OF_CONDUCT.md` (Contributor Covenant), `SECURITY.md` (private vulnerability reporting via GitHub),
  `GOVERNANCE.md`, `LICENSE` (Apache-2.0), DCO sign-off on commits.
- Issue and PR templates, labels (`good first issue`, `help wanted`, `format:<name>`), CODEOWNERS.
- Docs site (MkDocs or Docusaurus) built from `docs/` and published to GitHub Pages: install, configure, every
  format's client setup, API reference, architecture, ADRs.
- Small, reviewable PRs; every behavior change comes with tests in the matching layer.

## 15. Non-goals for phase 1

- Building packages (CI/CD) - Stashyard stores and serves them.
- Multi-site/geo replication (later: pull or push replication between clusters).
- A Terraform provider and the Artifactory-compatible API (later).

## 16. Phase 1 acceptance criteria

- Every format in section 4: remote, local and virtual repos work with the real clients, and the live upstream
  tests prove real packages download, verify, cache, survive upstream loss and are fetched upstream only once.
- Remotes for Docker Hub, MCR, ACR, ECR, ghcr.io, npmjs, Maven Central and the Gradle Plugin Portal are
  configurable (tested against fakes that speak the same protocols and auth flows).
- Two nodes on one Postgres and one object store: an upload through one node is immediately downloadable through
  the other; killing a node loses nothing.
- Vulnerable versions (critical/high) are blocked per policy, re-evaluated after DB refresh, with exceptions and
  reports in the portal.
- Time-based cleanup with per-folder clean-up/keep-forever rules works on every local repo, with dry-run and
  restore.
- OIDC, SAML and local login; groups; permission targets with read and deploy; audit log.
- Users create, scope, rotate and revoke their own API keys; keys expire (1-year default maximum); "set me up"
  snippets work with the real clients for every format; admins can see and revoke all keys.
- Helm chart installs on kind in CI; docker compose stack runs locally; docs cover AKS and VM installs.
- All CI layers in section 13 green on `main`, including the nightly full live-upstream run.
