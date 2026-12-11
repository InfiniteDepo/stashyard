# 0009. Test the S3 driver against Garage

- Status: accepted
- Date: 2026-12-10

## Context

Requirements §13 layer 3 names MinIO for S3 integration tests. MinIO no longer publishes community container
images (Docker Hub and quay.io both refuse pulls), so CI cannot depend on them. Garage is AGPL-licensed, but it runs only as a separate test container and is never
linked into or shipped with Stashyard, so its license does not affect ours. It is listed in requirements §2 as a supported S3-compatible store and
publishes images (`dxflrs/garage`).

## Decision

The storage conformance suite runs against Garage for S3 (and Azurite for Azure Blob). `test/services/up.sh`
starts both plus PostgreSQL, configures Garage with a fixed dummy test key and bucket, and prints the environment
variables the tests read. The driver itself stays generic S3 (path-style addressing optional, newer default
checksums disabled for compatibility).

## Consequences

S3 compatibility is proven against a second implementation besides AWS. If MinIO images return, adding a second
S3 target to the suite is a few lines in `up.sh`. Requirements §13 should read "MinIO or Garage" next time it is
revised.
