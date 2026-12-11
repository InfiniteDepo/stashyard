-- SPDX-License-Identifier: Apache-2.0
DROP TABLE vuln_events;
DROP TABLE vuln_exceptions;
DROP TABLE artifact_vulns;
DROP TABLE vuln_state;
DROP TABLE vuln_feeds;
DROP TABLE vuln_affected;
DROP TABLE vuln_advisories;
DROP INDEX artifacts_purl;
ALTER TABLE artifacts DROP COLUMN purl, DROP COLUMN licenses, DROP COLUMN published_at;
