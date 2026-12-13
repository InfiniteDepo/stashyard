-- SPDX-License-Identifier: Apache-2.0
-- Storage usage per repository and quotas (docs/how-to/storage-quotas.md). The counters are kept by triggers in the
-- transaction of every change of artifacts and trash, so reading a repository's usage never scans its artifacts,
-- and the artifact store checks a quota against them under the row lock the change took.

-- One row per repository. bytes is the logical size: every artifact counted at its full size, even when its blob is
-- shared with other artifacts or repositories (blobs.size counts each blob once).
CREATE TABLE repository_usage (
    repository_id bigint PRIMARY KEY REFERENCES repositories (id) ON DELETE CASCADE,
    artifacts     bigint NOT NULL DEFAULT 0,
    bytes         bigint NOT NULL DEFAULT 0,
    trash_items   bigint NOT NULL DEFAULT 0,
    trash_bytes   bigint NOT NULL DEFAULT 0,
    -- Whether the last upload left the repository over a soft limit, so crossing it is logged and audited once.
    soft_exceeded boolean NOT NULL DEFAULT false
);

CREATE FUNCTION repository_usage_create() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO repository_usage (repository_id) VALUES (NEW.id);
    RETURN NULL;
END $$;
CREATE TRIGGER repositories_usage AFTER INSERT ON repositories FOR EACH ROW EXECUTE FUNCTION repository_usage_create();

-- Inserts and deletes are counted per statement, so a cleanup batch deleting many artifacts updates each
-- repository's row once. A repository being deleted has no row left to update by then, or loses it with the
-- repository.
CREATE FUNCTION repository_usage_artifacts_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE repository_usage u SET artifacts = u.artifacts + d.n, bytes = u.bytes + d.b
    FROM (SELECT repository_id, count(*) AS n, sum(size) AS b FROM new_rows GROUP BY repository_id) d
    WHERE u.repository_id = d.repository_id;
    RETURN NULL;
END $$;
CREATE FUNCTION repository_usage_artifacts_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE repository_usage u SET artifacts = u.artifacts - d.n, bytes = u.bytes - d.b
    FROM (SELECT repository_id, count(*) AS n, sum(size) AS b FROM old_rows GROUP BY repository_id) d
    WHERE u.repository_id = d.repository_id;
    RETURN NULL;
END $$;
-- Only an overwrite changes an artifact's size; download counts, holds and touches update other columns and
-- skip this trigger.
CREATE FUNCTION repository_usage_artifacts_resize() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE repository_usage SET bytes = bytes - OLD.size WHERE repository_id = OLD.repository_id;
    UPDATE repository_usage SET bytes = bytes + NEW.size WHERE repository_id = NEW.repository_id;
    RETURN NULL;
END $$;
CREATE TRIGGER artifacts_usage_insert AFTER INSERT ON artifacts REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION repository_usage_artifacts_insert();
CREATE TRIGGER artifacts_usage_delete AFTER DELETE ON artifacts REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION repository_usage_artifacts_delete();
CREATE TRIGGER artifacts_usage_resize AFTER UPDATE OF size, repository_id ON artifacts FOR EACH ROW
    WHEN (OLD.size IS DISTINCT FROM NEW.size OR OLD.repository_id IS DISTINCT FROM NEW.repository_id)
    EXECUTE FUNCTION repository_usage_artifacts_resize();

CREATE FUNCTION repository_usage_trash_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE repository_usage u SET trash_items = u.trash_items + d.n, trash_bytes = u.trash_bytes + d.b
    FROM (SELECT repository_id, count(*) AS n, sum(size) AS b FROM new_rows GROUP BY repository_id) d
    WHERE u.repository_id = d.repository_id;
    RETURN NULL;
END $$;
CREATE FUNCTION repository_usage_trash_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE repository_usage u SET trash_items = u.trash_items - d.n, trash_bytes = u.trash_bytes - d.b
    FROM (SELECT repository_id, count(*) AS n, sum(size) AS b FROM old_rows GROUP BY repository_id) d
    WHERE u.repository_id = d.repository_id;
    RETURN NULL;
END $$;
CREATE TRIGGER trash_usage_insert AFTER INSERT ON trash REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION repository_usage_trash_insert();
CREATE TRIGGER trash_usage_delete AFTER DELETE ON trash REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION repository_usage_trash_delete();

-- The counters of existing repositories. Creating the triggers above locked artifacts and trash against writes
-- until this migration commits, so no change is counted twice or missed.
INSERT INTO repository_usage (repository_id, artifacts, bytes, trash_items, trash_bytes)
SELECT r.id, coalesce(a.n, 0), coalesce(a.b, 0), coalesce(t.n, 0), coalesce(t.b, 0)
FROM repositories r
LEFT JOIN (SELECT repository_id, count(*) AS n, sum(size) AS b FROM artifacts GROUP BY repository_id) a
    ON a.repository_id = r.id
LEFT JOIN (SELECT repository_id, count(*) AS n, sum(size) AS b FROM trash GROUP BY repository_id) t
    ON t.repository_id = r.id;
