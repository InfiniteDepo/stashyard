-- SPDX-License-Identifier: Apache-2.0
-- Builds pin artifacts through release_refs: take their references back before dropping them.
UPDATE artifacts a SET release_refs = a.release_refs - b.n
FROM (SELECT repository_id, path, count(*) AS n FROM build_artifacts GROUP BY repository_id, path) b
WHERE a.repository_id = b.repository_id AND a.path = b.path;
COMMENT ON COLUMN artifacts.release_refs IS NULL;
DROP TABLE build_promotions;
DROP TABLE build_dependencies;
DROP TABLE build_artifacts;
DROP TABLE builds;
