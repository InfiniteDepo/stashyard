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

.PHONY: all build run test cover lint fmt vet license-check vulncheck check clean help

all: check build ## Run all checks, then build

build: ## Build bin/stashyard
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/stashyard

run: build ## Build and run a node on :8080
	./$(BIN) serve

test: ## Run unit tests with the race detector
	CGO_ENABLED=1 $(GO) test -race -coverpkg=./... -coverprofile=coverage.out ./...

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

vulncheck: ## Check dependencies for known vulnerabilities
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...

check: vet lint license-check test ## Run the checks CI runs

clean: ## Remove build output
	rm -f $(BIN) coverage.out

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'
