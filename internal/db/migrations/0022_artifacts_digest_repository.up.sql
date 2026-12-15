-- SPDX-License-Identifier: Apache-2.0
-- Two indexes on artifacts for the Artifactory-compatible API (ADR 0020).
--
-- Files by content within given repositories (a checksum deploy finds a readable copy of the content in the
-- repositories the caller may read, artifact.Store.ByDigest). With the index on blob_digest alone, every copy of the
-- content is fetched from the table and dropped when it is in another repository, so the work grows with copies the
-- caller may not read: 1.2 to 1.9 ms with 20,000 such copies among 1,040,000 files, against 0.02 to 0.03 ms with
-- repository_id in the index, where those copies are skipped in the index and never read. The index on blob_digest
-- alone stays: dropping it needs an ACCESS EXCLUSIVE lock, which would queue every read and write of artifacts behind
-- any open transaction. While it stays, the planner may still choose it when it estimates that the caller's
-- repositories hold most of the table's files; a later migration can drop it.
--
-- Files under a folder, in byte order of their paths (storage info and listings, artifact.Store.Files and
-- Children): path's collation is the database's, whose order a prefix need not follow, so the range of paths under a
-- folder is looked up in byte order (COLLATE "C"), which needs an index in that order. Without it every folder info
-- or listing reads the whole repository.
--
-- Each build holds a SHARE lock on artifacts, which blocks every write to it (uploads, deletes, remote fetches into a
-- cache, download counts, VACUUM) but not reads, until it is done: up to about 0.7 s per million files for each
-- index (0.26 s and 0.37 s per million measured on PostgreSQL 16). Give up rather than queue behind a long
-- transaction, which would stall every upload behind this one; the migration is retried on the next start.
SET LOCAL lock_timeout = '10s';

CREATE INDEX artifacts_blob_digest_repository ON artifacts (blob_digest, repository_id);
CREATE INDEX artifacts_repository_path_c ON artifacts (repository_id, (path COLLATE "C"));
