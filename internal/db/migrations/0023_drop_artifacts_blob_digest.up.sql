-- SPDX-License-Identifier: Apache-2.0
-- Drop the index on artifacts (blob_digest) alone, which migration 0022 left in place. Its work is done by
-- artifacts_blob_digest_repository (blob_digest, repository_id), whose leading column serves every lookup by content
-- alone (garbage collection's "is this blob still referenced", the foreign key to blobs) as well as by content within
-- given repositories. While both exist, the planner may pick the narrower one for a lookup within repositories when
-- it estimates that those repositories hold most of the table's files, and read every copy of the content; with it
-- gone, such a lookup skips the copies in other repositories in the index. Every write to artifacts also stops
-- maintaining it.
--
-- DROP INDEX takes an ACCESS EXCLUSIVE lock on artifacts, which queues every read and write of it behind any open
-- transaction that has touched it, and every later one behind the drop. The drop itself is instant once it holds the
-- lock. Give up rather than queue behind a long transaction, which would stall every request behind this one; the
-- migration is retried on the next start.
SET LOCAL lock_timeout = '10s';

DROP INDEX artifacts_blob_digest;
