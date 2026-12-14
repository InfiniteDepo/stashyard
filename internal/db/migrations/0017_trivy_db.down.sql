-- SPDX-License-Identifier: Apache-2.0
-- Trivy's advisories go with their source column; OSV's ids are unique again without it.
SET LOCAL lock_timeout = '10s';
DELETE FROM vuln_affected WHERE advisory_source = 'trivy';
DELETE FROM vuln_advisories WHERE source = 'trivy';
DELETE FROM vuln_feeds WHERE feed = 'Trivy';
DROP INDEX vuln_affected_advisory;
ALTER TABLE vuln_affected DROP CONSTRAINT vuln_affected_advisory_source_advisory_id_fkey, DROP COLUMN advisory_source;
DROP INDEX vuln_advisories_id;
ALTER TABLE vuln_advisories DROP CONSTRAINT vuln_advisories_pkey, DROP COLUMN source, ADD PRIMARY KEY (id);
ALTER TABLE vuln_affected ADD FOREIGN KEY (advisory_id) REFERENCES vuln_advisories (id) ON DELETE CASCADE;
CREATE INDEX vuln_affected_advisory ON vuln_affected (advisory_id);
UPDATE vuln_state SET generation = generation + 1;
