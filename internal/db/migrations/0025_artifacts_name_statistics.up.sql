-- SPDX-License-Identifier: Apache-2.0
--
-- Statistics on a file's name, the last segment of its path: the expression AQL and the Artifactory quick searches
-- compare a name criterion with (split_part(path, '/', -1)). Without them PostgreSQL takes a pattern on the name
-- to match a fixed small share of the files, also one matching all of them (*.bin, *), and plans a sort of every
-- matching file for a page of results where reading the paths in order would stop at the page's end. With them
-- it knows how many names a pattern matches. They are filled by ANALYZE, which autovacuum runs later anyway; it is
-- run here so that they apply from the start, and reads a sample of the table, not all of it.
CREATE STATISTICS IF NOT EXISTS artifacts_name ON (split_part(path, '/', -1)) FROM artifacts;
ANALYZE artifacts;
