-- SPDX-License-Identifier: Apache-2.0
--
-- Statistics on a file's name, the last segment of its path: the expression AQL and the Artifactory quick searches
-- compare a name criterion with (split_part(path, '/', -1)). Without them PostgreSQL takes a pattern on the name
-- to match a fixed small share of the files, also one matching all of them (*.bin, *), and plans a sort of every
-- matching file for a page of results where reading the paths in order would stop at the page's end. With them
-- it knows how many names a pattern matches. They are filled by ANALYZE, which autovacuum runs later anyway; it is
-- run here so that they apply from the start, and reads a sample of the table, not all of it.
--
-- Both take SHARE UPDATE EXCLUSIVE on artifacts, as a vacuum does. An ordinary autovacuum gives way to them, but an
-- anti-wraparound one does not, and may run for hours on a large table: give up rather than wait behind it holding
-- the migration lock, which every other starting node waits on. The migration is retried on the next start.
SET LOCAL lock_timeout = '30s';

CREATE STATISTICS IF NOT EXISTS artifacts_name ON (split_part(path, '/', -1)) FROM artifacts;
ANALYZE artifacts;
