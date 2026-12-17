-- SPDX-License-Identifier: Apache-2.0
-- Builds the index again: a SHARE lock on artifacts, which blocks writes to it (not reads) until it is done, about
-- 0.3 s per million files.
SET LOCAL lock_timeout = '10s';
CREATE INDEX artifacts_blob_digest ON artifacts (blob_digest);
