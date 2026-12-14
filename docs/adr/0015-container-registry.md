---
title: "0015. Container registry: images as artifact folders, tag-based cleanup and Trivy scans"
description: "ADR 0015: Stashyard's OCI registry stores images as artifact folders, cleans up by tag, shares layers safely across repos and scans images with Trivy on pull."
---
# 0015. Container registry: images as artifact folders, tag-based cleanup and Trivy scans

- Status: accepted
- Date: 2026-12-11

## Context

Requirements §4 ask for a Docker/OCI registry implementing the distribution spec v1.1 (chunked and resumable
uploads, cross-repository mounts, referrers, multi-architecture images) with remote, local and virtual
repositories; §3.1 for cleanup that works on tags and never deletes a layer a remaining manifest uses; §6 for a
Trivy content scan of every image before its manifest is first served. Nodes are stateless (ADR 0004), content is
addressed by digest (ADR 0005) and formats are modules on shared services (ADR 0007).

## Decision

- **The registry API is mounted at the root.** Clients only speak `/v2/`, so formats can claim root path patterns
  (`format.RootMounter`). The first segment of the image name is the Stashyard repository; the rest is the image.
- **Images are folders of ordinary artifacts**: `<image>/_manifests/<digest>`, `<image>/_tags/<tag>` (the same
  blob as its manifest) and `<image>/_blobs/<digest>`. Permissions, legal holds, the trash and reports work on
  images without registry-specific code. Manifest references (layers, children,
  subject) are kept in artifact metadata, with an index on the subject for the referrers API. A manifest is accepted
  only when everything it references is already in the image, and the push marks those artifacts updated, so a
  cleanup planned before the push skips them.
- **Chunked uploads are sessions in PostgreSQL.** Each chunk is stored as a blob of its own and listed in an
  `upload_sessions` row; finishing streams the parts into one verified blob. Any node can take any chunk, and blob
  garbage collection treats listed parts as referenced. Idle sessions expire after 12 hours.
- **Format tables live in the core migration sequence.** ADR 0007 put format-specific tables in each format's own
  migrations directory; with one runner and one schema version (ADR 0008), separate sequences would need a second
  version table and ordering rules between them for no benefit. Registry tables (`upload_sessions`, `image_scans`)
  are in the numbered core migrations, which amends that part of ADR 0007.
- **Cleanup plans by format.** A format can replace the default planner (`cleanup.RegisterPlanner`). The registry's
  planner runs the ordinary rules over tags (seen as `<image>/<tag>`) and over untagged manifests nothing points at
  (`<image>/_untagged/<digest>`), then marks everything the kept ones reach (index children, layers, referrers of a
  kept manifest, the subject of a kept referrer) and deletes the rest of what the deleted ones held. The plan is
  still a list of artifacts with a rule and a reason, so previews, conditional batched deletes, the trash and the
  audit log are unchanged.
- **Trivy runs as a command, not a library.** Stashyard writes the image as an OCI layout to a temporary directory
  and runs `trivy image --input` (standalone with a database cache, offline, or as a client of a Trivy server).
  The container image bundles the binary. Embedding Trivy as a Go library would add hundreds of dependencies to the
  binary and tie Stashyard's release cadence to Trivy's. Results are stored per manifest digest in `image_scans`,
  scanned once under an advisory lock on first pull, rescanned in the background after a TTL, and evaluated with
  the existing policies and exceptions. A failed first scan fails the pull closed.

## Consequences

- Image content is shared across repositories and images by digest; a cleanup frees only layers nothing else uses,
  which the preview reports.
- The registry's internal folders appear in permission paths (`team/**` covers an image and its parts); formats
  can hide such folders from the portal's tree and search (`format.Lister`), and the registry shows only images and
  their `_tags`.
- Image scans need the Trivy binary and its database: without network access, the database must be imported or a
  Trivy server provided, or first pulls fail with 503. Turning scans off (empty `trivy.path`) is explicit and logged.
- Remote registries whose credentials expire within hours (Amazon ECR, Azure workload identity) need refreshing
  credential providers, which are not built yet.
- CI runs the distribution-spec conformance suite and the docker CLI against the two-node compose stack.
