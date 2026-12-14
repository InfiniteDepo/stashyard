---
title: "0007. Each package format is a self-contained module"
description: "ADR 0007: each Stashyard package format is a self-contained Go module with local, remote and virtual repositories, added with one registration line and tests."
---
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
- A format also brings its portal Set me up snippets (`format.Snippeter`, served by the API) and its upload plan
  (`format.Uploader`: how the portal uploads files, or which client publishes them, served by
  `GET /api/v1/formats/{name}`). It registers the OSV ecosystem of each package URL type it produces
  (`vuln.RegisterPURLType`), and each ecosystem's version ordering, pre-release rule and whether its advisories are
  a default feed (`vuln.RegisterEcosystem`), declaring those ecosystems in `format.Ecosystemer`. Package URL types
  OSV has no ecosystem for register the version order cleanup ranks them by (`vuln.RegisterVersionOrder`). An
  ecosystem also says how its package names compare and which names its advisories are looked up by (a
  distribution's source package), and a package URL type how its version is written (RPM's epoch) and its source
  package named. A format registers the file name suffixes of the package archives whose content is scanned
  (`vuln.RegisterArchiveSuffixes`), and how cleanup scopes the versions of its package URL types: per folder,
  qualifier, architecture or not at all (`cleanup.RegisterScope`). It registers the repository settings and
  operations that apply to some formats only which its repositories have (`repo.RegisterFeatures`: a Maven version
  policy, a docker remote's cloud identity, a Go remote's checksum database keys, generic export targets and build
  promotion) and, for distribution packages, the distributions its repositories may hold and how their package
  URLs name them (`repo.RegisterDistributions`); repository validation refuses the settings for other formats, and
  `GET /api/v1/formats/{name}` describes them. So neither repository validation, the vulnerability gate nor cleanup
  lists formats; a test fails when a format lacks any of these. The portal's repository form keeps the settings it
  shows per format in one table (`web/src/formatFeatures.ts`), which an end-to-end test checks against the
  server's descriptions.
- Each format ships `docs/formats/<name>.md` and real-client tests.

## Consequences

The interface will change while the first formats (generic, OCI, npm, Maven) are built; it is considered stable
only after those four. Format-specific tables are allowed but live in the format's own migrations directory.
