-- SPDX-License-Identifier: Apache-2.0
-- Files by content within given repositories (ADR 0020: a checksum deploy finds a readable copy of the content in the
-- repositories the caller may read). With an index on blob_digest alone, every copy of the content was fetched from
-- the table and then dropped when in another repository, so the work grew with copies the caller may not read. With
-- repository_id in the index, those copies are skipped in the index and never read. The new index serves every query
-- the old one did (blob_digest leads), so it replaces it.

-- The build holds a SHARE lock on artifacts, which blocks writes to it (uploads, deletes) until it is done: about a
-- second per million files. Give up rather than queue behind a long transaction, which would stall every upload
-- behind this one; the migration is retried on the next start.
SET LOCAL lock_timeout = '10s';

CREATE INDEX artifacts_blob_digest_repository ON artifacts (blob_digest, repository_id);
DROP INDEX artifacts_blob_digest;
