-- SPDX-License-Identifier: Apache-2.0
DROP TABLE build_retention_schedule;
DROP TABLE build_retention_runs;
DELETE FROM settings WHERE key = 'buildRetention';
