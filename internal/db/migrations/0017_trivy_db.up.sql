-- SPDX-License-Identifier: Apache-2.0
-- Trivy's vulnerability database as a second advisory source (docs/vulnerabilities.md#trivy-db). Advisories are
-- keyed by their source and id: a Trivy record and an OSV record may carry the same id (OSV's Alpine records are
-- named by CVE), and each source's refresh replaces only its own rows. The gate merges them as aliases.

-- Changing the keys locks both tables against reads and writes until this migration commits, and rebuilds their
-- indexes. Give up rather than queue behind long transactions (which would stall every gate check behind this
-- one); the migration is retried on the next start.
SET LOCAL lock_timeout = '10s';

ALTER TABLE vuln_affected DROP CONSTRAINT vuln_affected_advisory_id_fkey;
ALTER TABLE vuln_advisories
    ADD COLUMN source text NOT NULL DEFAULT 'osv' CHECK (source IN ('osv', 'trivy')),
    DROP CONSTRAINT vuln_advisories_pkey,
    ADD PRIMARY KEY (source, id);
-- Lookups by id or alias (GET /api/v1/vulnerabilities/advisories/{id}) across sources.
CREATE INDEX vuln_advisories_id ON vuln_advisories (id);

ALTER TABLE vuln_affected
    ADD COLUMN advisory_source text NOT NULL DEFAULT 'osv',
    ADD FOREIGN KEY (advisory_source, advisory_id) REFERENCES vuln_advisories (source, id) ON DELETE CASCADE;
DROP INDEX vuln_affected_advisory;
CREATE INDEX vuln_affected_advisory ON vuln_affected (advisory_id, advisory_source);
