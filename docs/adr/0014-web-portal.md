---
title: "0014. Web portal: a React build embedded in the binary, served at /ui/"
description: "ADR 0014: Stashyard's web portal is a TypeScript, React and Vite build embedded in the Go binary and served at /ui/, using only the public REST API to work."
---
# 0014. Web portal: a React build embedded in the binary, served at /ui/

- Status: accepted
- Date: 2026-12-11

## Context

Requirements §2 and §8 call for a TypeScript, React and Vite portal, embedded in the Go binary (ADR 0003), that
does everything through the REST API, meets WCAG 2.1 AA, works on phones and has light and dark themes. §13 asks
for tsc, ESLint, Prettier and Vitest checks and Playwright tests on the compose stack, including OIDC and SAML
sign-in. Repository formats own their own URL space (ADR 0007), so the portal must not collide with repository or
client paths.

## Decision

- **Served at `/ui/`**, with `/` redirecting there. Formats are mounted under `/<format>/` and the API under
  `/api/`, so no repository name can shadow a portal page. Unknown paths under `/ui/` serve `index.html` so deep
  links work.
- **Embedded build.** Vite writes to `internal/portal/dist`, which `go:embed` includes. `make build` and the
  Dockerfile build the portal first; a plain `go build` still works and serves a "portal not built" page, so Go
  development and Go-only CI jobs do not need Node.
- **Session cookie plus a request header for CSRF.** The portal signs in to the existing session endpoints; every
  state-changing request sends `X-Stashyard-Request: 1`, which a cross-site form cannot send. No token is kept in
  browser storage.
- **Few runtime dependencies**: React and React DOM only. Routing is a small History API router and data loading a
  small hook, which is enough for a few dozen pages and avoids following the churn of router and query libraries.
  The styling is one hand-written stylesheet with CSS variables for both themes.
- **A strict Content-Security-Policy** (self only, no inline scripts), long-lived caching for hashed assets and no
  caching for `index.html`.
- **Server additions made for the portal stay general API**: folder listing, single-artifact metadata, search,
  node heartbeats, storage use and the job queue are documented endpoints any client can use. The uploader of an
  artifact is now recorded.
- **Browser tests run against the real compose stack** with Keycloak as both the OIDC provider and the SAML IdP.
  Playwright runs in its container inside the compose network, so the IdP and Stashyard are reached by the same
  host names as the browser's redirects, and axe checks accessibility in both themes.

## Consequences

- A format adding a new top-level path must add it to the dev server proxy in `web/vite.config.ts`.
- Search is a substring match in Postgres (`ILIKE`), fine for phase 1 sizes; a search index is a candidate for the
  performance work (requirements §12).
- Readers request exceptions and `scan-exception` holders approve or reject them (a request table beside the
  exceptions; approval creates the exception in the same transaction). The 403 message of a blocked download links
  to the pre-filled form, so the portal URL is part of the client-facing message.
- The server-wide vulnerability policy is shown read-only, because it is server configuration; per-repository
  policies are edited with the repository.
- Repository and permission target names cannot be `new`, the portal's page for creating one.
