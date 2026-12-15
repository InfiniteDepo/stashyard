-- SPDX-License-Identifier: Apache-2.0
SET LOCAL lock_timeout = '10s';
CREATE INDEX artifacts_blob_digest ON artifacts (blob_digest);
DROP INDEX artifacts_blob_digest_repository;
