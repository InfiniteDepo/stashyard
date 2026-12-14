-- SPDX-License-Identifier: Apache-2.0
-- SHA-1 and MD5 of each blob (ADR 0020): the Artifactory-compatible API reports them (file info, X-Checksum-* headers,
-- AQL actual_sha1/actual_md5) and searches by them. Blobs stay addressed by sha256 only; these columns are never used
-- to identify content for a write.
--
-- Expand-only and fast on a large store: the columns are nullable with no default (a catalog change), the checks are
-- added NOT VALID (every existing value is NULL, and new writes are checked), and the partial indexes start empty
-- (building them reads the table once, writing nothing).
-- Every upload fills the columns from this release on; the blob.checksums job fills older blobs, and those written by
-- nodes of the previous release during a rolling upgrade.
ALTER TABLE blobs ADD COLUMN sha1 text, ADD COLUMN md5 text;
ALTER TABLE blobs ADD CONSTRAINT blobs_sha1_hex CHECK (sha1 ~ '^[0-9a-f]{40}$') NOT VALID,
                  ADD CONSTRAINT blobs_md5_hex CHECK (md5 ~ '^[0-9a-f]{32}$') NOT VALID;
CREATE INDEX blobs_sha1 ON blobs (sha1) WHERE sha1 IS NOT NULL;
CREATE INDEX blobs_md5 ON blobs (md5) WHERE md5 IS NOT NULL;
