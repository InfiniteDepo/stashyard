# 0007. Each package format is a self-contained module

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §1.5 and §4: about 30 formats, each with remote, local and virtual repositories. Adding a format must
not require changes outside its package plus one registration line.

## Decision

- Each format lives in `internal/formats/<name>` and implements a `format.Format` interface that provides:
  its name, HTTP routes under `/<format>/<repo>/...` (and any client-mandated paths), metadata generation and
  merging (for virtual repos), path layout, how to fetch from an upstream (for remote repos), and how to map an
  artifact to scan coordinates (ecosystem, name, version).
- The core supplies everything shared through a `format.Services` handle: storage and the upload protocol,
  repository config, auth and permission checks, the vulnerability gate, single-flight remote fetch, the metadata
  cache with invalidation, and audit logging. Formats never touch SQL or the storage driver directly.
- Formats register in one file, `internal/formats/all/all.go`.
- A format also brings its portal Set me up snippets (`format.Snippeter`, served by the API) and registers the OSV
  ecosystem of each package URL type it produces (`vuln.RegisterPURLType`), so neither the portal nor the
  vulnerability gate lists formats.
- Each format ships `docs/formats/<name>.md` and real-client tests.

## Consequences

The interface will change while the first formats (generic, OCI, npm, Maven) are built; it is considered stable
only after those four. Format-specific tables are allowed but live in the format's own migrations directory.
