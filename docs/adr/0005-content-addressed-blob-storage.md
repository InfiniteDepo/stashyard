---
title: "0005. Content-addressed blob storage and the upload commit protocol"
description: "ADR 0005: Stashyard stores content by sha256 on Azure Blob, S3 or a filesystem, with an upload commit protocol that never leaves lost or half-written artifacts."
---
# 0005. Content-addressed blob storage and the upload commit protocol

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §1.2 (no lost or half-written artifacts, every blob verified by sha256), §3.1 (safe cleanup of shared
layers) and §5 (dedup, GC with grace period). Backends: Azure Blob, S3-compatible and local filesystem.

## Decision

- One `storage.Driver` interface (streaming `Put`, `Get` with byte ranges, `Stat`, `Move`/copy, `Delete`, `List`),
  implemented for filesystem, S3 and Azure Blob, all validated by one shared conformance test suite.
- Blob keys are `blobs/sha256/<aa>/<digest>`. Identical content is stored once.
- Upload protocol:
  1. stream to `uploads/<uuid>` while hashing; never buffer whole files in memory;
  2. verify size and sha256 (against the client-declared digest where the format provides one);
  3. move to the content-addressed key (no-op if it already exists);
  4. insert blob and artifact rows in one transaction; commit makes it visible on every node.
- References from artifacts/manifests to blobs are rows in Postgres. GC is mark-and-sweep over those rows, and
  only deletes blobs unreferenced for longer than a grace period (default 24h) so in-flight uploads and pushes
  are never collected. Orphaned `uploads/` objects are swept after the same grace period.
- Reads re-verify the digest while streaming where cheap. The optional local disk cache only takes a blob read in
  full whose digest and size matched, and starts empty on every process start; full reads from it are verified
  again, range reads are not.

## Consequences

Crashes at any step leave either nothing visible or a fully committed artifact, plus garbage the sweeper removes.
Cleanup deletes references, never bytes directly; only GC deletes bytes.
