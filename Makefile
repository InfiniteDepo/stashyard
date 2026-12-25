# SPDX-License-Identifier: Apache-2.0

GO       ?= go
BIN      := bin/stashyard
PKG      := github.com/infinitedepo/stashyard
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE     ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  := -s -w \
	-X $(PKG)/internal/buildinfo.Version=$(VERSION) \
	-X $(PKG)/internal/buildinfo.Commit=$(COMMIT) \
	-X $(PKG)/internal/buildinfo.Date=$(DATE)

export CGO_ENABLED ?= 0

.PHONY: all build build-go web web-deps web-check run test cover lint fmt vet license-check image-pins vulncheck vulncheck-provider pip-audit pip-audit-lock check clean help

all: check build ## Run all checks, then build

build: web build-go ## Build the portal, then bin/stashyard with the portal embedded

build-go: ## Build bin/stashyard only (embeds whatever portal build exists)
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/stashyard

web/node_modules: web/package.json web/package-lock.json
	cd web && npm ci --no-audit --no-fund
	@touch web/node_modules

web-deps: web/node_modules ## Install the portal's dependencies

web: web/node_modules ## Build the portal into internal/portal/dist
	cd web && npm run build

web-check: web/node_modules ## Portal checks: tsc, ESLint, Prettier and Vitest
	cd web && npm run typecheck && npm run lint && npm run format:check && npm test

run: build ## Build and run a node on :8080
	./$(BIN) serve

test: ## Run unit tests with the race detector
	CGO_ENABLED=1 $(GO) test -race -timeout 25m -coverpkg=./internal/...,./cmd/... -coverprofile=coverage.out ./...

cover: test ## Show test coverage per function
	$(GO) tool cover -func=coverage.out

lint: ## Run golangci-lint
	golangci-lint run

fmt: ## Format Go code
	gofmt -w .

vet: ## Run go vet
	$(GO) vet ./...

license-check: ## Check SPDX license headers
	./scripts/check-license-headers.sh

image-pins: ## Check that test and CI images are pinned by digest
	./scripts/check-image-pins.sh
	./scripts/check-image-pins_test.sh

# Pinned; the go command checks the module against the Go checksum database.
GOVULNCHECK_VERSION := v1.11.0

vulncheck: ## Fail on reachable known vulnerabilities in the Go module (exceptions: .github/vuln-exceptions.toml)
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -format json ./... > govulncheck.json
	scripts/vuln-gate.py govulncheck govulncheck.json

vulncheck-provider: ## The same for the Terraform provider's module (terraform/provider)
	cd terraform/provider && $(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -format json ./... > ../../govulncheck-provider.json
	scripts/vuln-gate.py govulncheck govulncheck-provider.json

# pip-audit exits 1 both on findings and on errors, so the gate decides: it fails on a missing or partial report.
pip-audit: ## Fail on known vulnerabilities in the Python tooling (pip install --require-hashes -r requirements-audit.txt)
	rm -f pip-audit-docs.json pip-audit-tools.json
	-pip-audit --strict --progress-spinner off -f json -o pip-audit-docs.json --require-hashes -r requirements-docs.lock
	-pip-audit --strict --progress-spinner off -f json -o pip-audit-tools.json --require-hashes -r requirements-audit.txt
	scripts/vuln-gate.py pip-audit pip-audit-docs.json pip-audit-tools.json

pip-audit-lock: ## Regenerate requirements-audit.txt (with hashes) from requirements-audit.in, in a container
	docker run --rm -e CUSTOM_COMPILE_COMMAND="make pip-audit-lock" -v "$(CURDIR):/src" -w /src python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 sh -euc '\
		pip install -q --root-user-action=ignore pip-tools==7.7.0 && \
		pip-compile -q --generate-hashes --strip-extras --allow-unsafe --no-emit-index-url \
			-o requirements-audit.txt requirements-audit.in && \
		sed -i "1i # SPDX-License-Identifier: Apache-2.0" requirements-audit.txt'

check: vet lint license-check image-pins test web-check ## Run the checks CI runs

clean: ## Remove build output
	rm -f $(BIN) coverage.out
	find internal/portal/dist -mindepth 1 ! -name .gitkeep -exec rm -rf {} +

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

.PHONY: services test-integration compose-up compose-down test-ha test-ha-upgrade test-registry test-k8s live-up test-live fuzz perf perf-portal bench

PERF_DB = postgres://stashyard:stashyard@127.0.0.1:55432/stashyard?sslmode=disable

perf: ## Run the load and large-blob memory tests (PERF_BLOB_MB=4096 for the nightly size; starts PostgreSQL)
	test/perf/postgres.sh
	STASHYARD_TEST_DATABASE_URL='$(PERF_DB)' STASHYARD_PERF=1 STASHYARD_PERF_BLOB_MB=$(or $(PERF_BLOB_MB),512) \
		$(GO) test -count=1 -timeout 40m -run '^TestPerf' -v ./internal/app/

perf-portal: build ## Run the portal's performance budget (PORTAL_PERF_PROFILE=throttled for the mobile profile)
	test/perf/portal.sh

bench: ## Run the hot-path benchmarks (starts PostgreSQL)
	test/perf/postgres.sh
	STASHYARD_TEST_DATABASE_URL='$(PERF_DB)' $(GO) test -run '^$$' -bench BenchmarkHotPaths -benchtime 1s -count 5 ./internal/app/

services: ## Start PostgreSQL, Garage (S3) and Azurite for integration tests
	@test/services/up.sh > .test-services.env && echo "wrote .test-services.env; run: . ./.test-services.env"

test-integration: services ## Run all tests including integration tests against real services
	set -a && . ./.test-services.env && set +a && CGO_ENABLED=1 $(GO) test -race -timeout 25m -coverpkg=./internal/...,./cmd/... -coverprofile=coverage.out ./...

compose-up: ## Start the two-node docker compose stack on :8080 (with the test upstream)
	docker compose -f deploy/compose/docker-compose.yml --profile test up -d --build --wait

compose-down: ## Stop the compose stack and delete its volumes
	docker compose -f deploy/compose/docker-compose.yml --profile test down -v

test-ha: ## Run multi-node HA tests against the compose stack
	$(GO) test -tags ha -count=1 -v ./test/ha/...

test-ha-upgrade: ## Rolling upgrade under load from the latest release (or BASE=<ref>, built) to this checkout, on the compose stack
	GO=$(GO) scripts/ha-upgrade.sh $(BASE)

test-k8s: ## Install the Helm chart on a kind cluster and smoke-test it (needs kind, kubectl and helm)
	test/k8s/smoke.sh

fuzz: ## Run every Go fuzz target for FUZZTIME each (default 10s)
	GO=$(GO) scripts/fuzz.sh

live-up: ## Start the compose stack with the recording proxy for the live upstream tests
	STASHYARD_TRIVY_PATH= docker compose -f deploy/compose/docker-compose.yml -f test/live/docker-compose.live.yml up -d --build --wait

test-live: ## Run the live upstream tests against the stack from live-up (LIVE_SET=full for every package, LIVE_FORMATS=go,cargo to pick formats)
	STASHYARD_LIVE_SET=$(or $(LIVE_SET),pr) STASHYARD_LIVE_FORMATS=$(LIVE_FORMATS) $(GO) test -tags live -count=1 -timeout 120m -v ./test/live/...

test-registry: ## Run the OCI conformance suite, every package client test and the Set me up snippets against the compose stack
	test/registry/run.sh
	test/clients/podman.sh
	test/clients/oras.sh
	test/clients/npm.sh
	test/clients/pnpm.sh
	test/clients/yarn.sh
	test/clients/maven.sh
	test/clients/pypi.sh
	test/clients/rubygems.sh
	test/clients/go.sh
	test/clients/nuget.sh
	test/clients/cargo.sh
	test/clients/helm.sh
	test/clients/apt.sh
	test/clients/apk.sh
	test/clients/rpm.sh
	test/clients/conda.sh
	test/clients/composer.sh
	test/clients/terraform.sh
	test/clients/conan.sh
	test/clients/cocoapods.sh
	test/clients/pub.sh
	test/clients/swift.sh
	test/clients/cran.sh
	test/clients/hex.sh
	test/clients/huggingface.sh
	test/clients/gitlfs.sh
	test/clients/ansible.sh
	test/clients/puppet.sh
	test/clients/chef.sh
	test/clients/bazel.sh
	test/clients/vagrant.sh
	test/clients/snippets.sh

.PHONY: dev dev-web e2e e2e-up e2e-down

E2E_COMPOSE := docker compose -f deploy/compose/docker-compose.yml -f test/e2e/docker-compose.e2e.yml --profile e2e

dev: web/node_modules ## Node on :8080 and portal on :5173, both with hot reload (configure the node as for make run)
	GO=$(GO) scripts/dev.sh

dev-web: web/node_modules ## Portal dev server only, with hot reload on :5173, against a node on :8080 (STASHYARD_URL to change)
	cd web && npm run dev

e2e-up: web/node_modules ## Start the compose stack with Keycloak for the browser tests
	STASHYARD_OSV_URL= STASHYARD_TRIVY_PATH= $(E2E_COMPOSE) up -d --build --wait lb keycloak

e2e: e2e-up ## Run the Playwright browser tests against the compose stack
	$(E2E_COMPOSE) run --rm playwright

e2e-down: ## Stop the browser-test stack and delete its volumes
	$(E2E_COMPOSE) down -v

.PHONY: docs docs-llms docs-serve release-snapshot

docs: ## Build the docs site into site/ with mkdocs --strict and check it as CI does (pip install --require-hashes -r requirements-docs.lock)
	scripts/check-docs-descriptions.py
	scripts/check-docs-repo-links.py
	scripts/gen-llms-full.py --check
	mkdocs build --strict
	scripts/check-docs-seo.py site

docs-llms: ## Regenerate docs/llms-full.txt from the documentation pages
	scripts/gen-llms-full.py

docs-serve: ## Serve the docs site with live reload on :8000/stashyard/
	mkdocs serve

release-snapshot: web ## Dry-run the release: GoReleaser builds everything into dist/ without publishing or signing
	IMAGE_REPO=$(or $(IMAGE_REPO),example-org/stashyard) goreleaser release --snapshot --clean --skip=publish,sign
