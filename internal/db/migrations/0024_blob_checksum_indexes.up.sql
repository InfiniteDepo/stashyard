-- SPDX-License-Identifier: Apache-2.0
-- stashyard:no-transaction
--
-- Indexes on blobs by SHA-1 and MD5, for the checksum search (api/search/checksum, ADR 0020 rollout step 6) and AQL
-- criteria on actual_sha1 and actual_md5: without them a lookup reads every blob. Partial: blobs whose checksums are
-- not known yet (the blob.checksums backfill fills them) are left out, and a lookup by a value implies the value is
-- not NULL, so the planner still uses them.
--
-- CONCURRENTLY, outside a transaction: uploads go on while each is built. A build that failed part way leaves an
-- invalid index of the same name, which IF NOT EXISTS would keep, so it is dropped first.
DROP INDEX CONCURRENTLY IF EXISTS blobs_sha1;
CREATE INDEX CONCURRENTLY IF NOT EXISTS blobs_sha1 ON blobs (sha1) WHERE sha1 IS NOT NULL;
DROP INDEX CONCURRENTLY IF EXISTS blobs_md5;
CREATE INDEX CONCURRENTLY IF NOT EXISTS blobs_md5 ON blobs (md5) WHERE md5 IS NOT NULL;
