---
title: "0003. Go backend, one static binary with embedded portal"
description: "ADR 0003: Stashyard's backend is written in Go and ships as one static binary with the web portal embedded, so operators deploy a single artifact on any host."
---
# 0003. Go backend, one static binary with embedded portal

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §2. The container ecosystem (OCI distribution, go-containerregistry, Trivy) is written in Go, and Go
has mature OIDC/SAML, Azure and AWS libraries. Operators want one artifact to deploy.

## Decision

- Backend in Go (latest stable), module `github.com/infinitedepo/stashyard`, CGO disabled.
- One binary, `stashyard`, serves the HTTP API, the format endpoints and the portal, and also provides the CLI
  (`stashyard serve`, `stashyard admin ...`, `stashyard apply`, `stashyard migrate`).
- The portal (TypeScript, React, Vite) is built to static files and embedded with `embed.FS`.
- Layout: `cmd/stashyard`, `internal/...` for all server code, `web/` for the portal, `docs/`, `deploy/`.
- Prefer the standard library (`net/http` routing, `log/slog`); every new dependency carries a one-line
  justification in its PR.

## Consequences

Cross-compiling for linux/darwin/windows on amd64/arm64 is trivial. Building the binary requires building the
portal first; `make build` does both, and a stub portal is embedded when `web/dist` is absent so Go-only
contributors are not blocked.
