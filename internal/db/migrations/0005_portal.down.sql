-- SPDX-License-Identifier: Apache-2.0
-- The pg_trgm extension stays: other database objects may use it.
DROP INDEX IF EXISTS artifacts_purl_trgm;
DROP INDEX IF EXISTS artifacts_path_trgm;
DROP TABLE vuln_exception_requests;
DROP TABLE nodes;
ALTER TABLE trash DROP COLUMN uploaded_by;
ALTER TABLE artifacts DROP COLUMN uploaded_by;
