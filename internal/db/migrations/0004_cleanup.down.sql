-- SPDX-License-Identifier: Apache-2.0
DROP TABLE cleanup_schedules;
DROP TABLE cleanup_runs;
DROP TABLE trash;
DROP INDEX artifacts_legal_hold;
ALTER TABLE artifacts DROP COLUMN legal_hold;
