-- SPDX-License-Identifier: Apache-2.0
-- SHA-1 and MD5 of each blob (ADR 0020): the Artifactory-compatible API reports them (file info, X-Checksum-* headers,
-- AQL actual_sha1/actual_md5). Blobs stay addressed by sha256 only; these columns are never used to identify content
-- for a write. Every upload fills them from this release on; the blob.checksums job fills older blobs, and those
-- written by nodes of the previous release during a rolling upgrade.

-- Adding the columns takes ACCESS EXCLUSIVE on blobs, which every upload's commit needs. Give up rather than queue
-- behind a long transaction (a GC scan, a report, pg_dump), which would stall every upload behind this one; the
-- migration is retried on the next start.
SET LOCAL lock_timeout = '10s';

-- Nullable with no default: a catalog change. The checks are added NOT VALID, so no existing row is read (every
-- existing value is NULL) while new writes are checked. No index: searching by these comes with its own migration,
-- and an index on them would make every backfill update a non-HOT one.
ALTER TABLE blobs ADD COLUMN sha1 text, ADD COLUMN md5 text;
ALTER TABLE blobs ADD CONSTRAINT blobs_sha1_hex CHECK (sha1 ~ '^[0-9a-f]{40}$') NOT VALID,
                  ADD CONSTRAINT blobs_md5_hex CHECK (md5 ~ '^[0-9a-f]{32}$') NOT VALID;

-- The backfill's progress, cluster-wide: one row. cursor is the last digest it visited, so a run continues where the
-- previous one stopped and wraps around at the end. pending_estimate is its estimate, at the end of its last run,
-- of the blobs still without checksums (the stashyard_blob_checksums_pending gauge). done_at is when a run last went
-- round every blob and found none left; runs rest for a while after it.
CREATE TABLE blob_checksum_state (
    id               boolean PRIMARY KEY DEFAULT true CHECK (id),
    cursor           text NOT NULL DEFAULT '',
    pending_estimate bigint,
    estimated_at     timestamptz,
    done_at          timestamptz
);
INSERT INTO blob_checksum_state DEFAULT VALUES;

-- Blobs the backfill could not read (object missing, or content failing its sha256): skipped until the retry
-- interval has passed, so they never hold up the others. Gone with the blob.
CREATE TABLE blob_checksum_failures (
    digest    text PRIMARY KEY REFERENCES blobs (digest) ON DELETE CASCADE,
    failed_at timestamptz NOT NULL DEFAULT now(),
    reason    text NOT NULL CHECK (reason IN ('missing', 'unreadable')),
    attempts  int NOT NULL DEFAULT 1
);
