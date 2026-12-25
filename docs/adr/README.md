---
title: "Architecture decision records"
description: "The architecture decision records (ADRs) behind Stashyard: licensing, the Go single binary, PostgreSQL, blob storage, formats, security, HA and replication."
---
# Architecture decision records

Short records of decisions that shape Stashyard. Scope lives in [`../requirements.md`](../requirements.md);
ADRs record *how* and *why*.

- Copy [`0000-template.md`](0000-template.md) to the next free number and open a PR.
- Status is one of `proposed`, `accepted`, `superseded by NNNN`, `deprecated`.
- Never rewrite an accepted ADR's decision; supersede it with a new one.

| # | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | accepted |
| [0002](0002-apache-2-license-everything-open.md) | Apache-2.0, every feature open | accepted |
| [0003](0003-go-backend-single-binary.md) | Go backend, one static binary with embedded portal | accepted |
| [0004](0004-postgres-source-of-truth-stateless-nodes.md) | PostgreSQL as the single source of truth; stateless nodes | accepted |
| [0005](0005-content-addressed-blob-storage.md) | Content-addressed blob storage and the upload commit protocol | accepted |
| [0006](0006-postgres-job-queue-and-locks.md) | Postgres job queue, advisory locks and cluster single-flight | accepted |
| [0007](0007-format-module-interface.md) | Each package format is a self-contained module | accepted |
| [0008](0008-own-migration-runner.md) | A small built-in migration runner | accepted |
| [0009](0009-s3-tests-against-garage.md) | Test the S3 driver against Garage | accepted |
| [0010](0010-bootstrap-authorization.md) | Bootstrap token authorization until users and permissions exist | superseded by 0011 |
| [0011](0011-identity-and-access.md) | Identity and access: users, groups, permission targets and API keys in Postgres | accepted |
| [0012](0012-vulnerability-gate.md) | Vulnerability gate on OSV advisories imported into Postgres | accepted |
| [0013](0013-cleanup-and-retention.md) | Cleanup and retention: planned runs, a trash table and legal holds | accepted |
| [0014](0014-web-portal.md) | Web portal: a React build embedded in the binary, served at /ui/ | accepted |
| [0015](0015-container-registry.md) | Container registry: images as artifact folders, tag-based cleanup and Trivy scans | accepted |
| [0016](0016-export-outbox.md) | Export targets through a transactional outbox | accepted |
| [0017](0017-build-info-and-promotion.md) | Build info and promotion on the release pin | accepted |
| [0018](0018-cross-site-replication.md) | Cross-site replication: a pull feed from a single home per repository | accepted |
| [0019](0019-scim-provisioning.md) | SCIM provisioning bound to a sign-in provider | accepted |
| [0020](0020-artifactory-api.md) | An Artifactory-compatible API subset under /artifactory | accepted |
| [0021](0021-git-server.md) | Git on gitdepo, with Stashyard integration and MCP for packages and images | accepted |
| [0022](0022-build-permissions-and-retention.md) | Build-name permissions, then build retention | accepted |
