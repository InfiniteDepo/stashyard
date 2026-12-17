-- SPDX-License-Identifier: Apache-2.0
-- stashyard:no-transaction
--
-- Builds the index again, CONCURRENTLY: writes to artifacts go on while it is built. A build that failed part way
-- leaves an invalid index of the same name, which IF NOT EXISTS would keep, so it is dropped first. Run with the
-- other nodes stopped (MigrateDown).
DROP INDEX CONCURRENTLY IF EXISTS artifacts_blob_digest;
CREATE INDEX CONCURRENTLY IF NOT EXISTS artifacts_blob_digest ON artifacts (blob_digest);
