-- SPDX-License-Identifier: Apache-2.0
-- Storage usage per repository and quotas (docs/how-to/storage-quotas.md). Triggers record every change of
-- artifacts and trash as a delta row in the transaction that makes it, taking no lock another change waits for;
-- the usage job folds the deltas into one row per repository, and a repository's usage is that row plus its
-- deltas not folded yet. Reading usage never scans artifacts.

-- Creating the triggers below locks artifacts and trash against writes until this migration commits, and the
-- backfill at the end scans both tables. Give up rather than queue behind long transactions (which would stall
-- every upload behind this one); the migration is retried on the next start.
SET LOCAL lock_timeout = '10s';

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

-- Changes not folded into repository_usage yet. No foreign key: a repository's own delete cascades to its artifacts,
-- whose deltas then name a repository that is gone; the usage job drops them.
CREATE TABLE repository_usage_delta (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL,
    artifacts     bigint NOT NULL DEFAULT 0,
    bytes         bigint NOT NULL DEFAULT 0,
    trash_items   bigint NOT NULL DEFAULT 0,
    trash_bytes   bigint NOT NULL DEFAULT 0
);
CREATE INDEX repository_usage_delta_repository ON repository_usage_delta (repository_id);

CREATE FUNCTION repository_usage_create() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO repository_usage (repository_id) VALUES (NEW.id);
    RETURN NULL;
END $$;
CREATE TRIGGER repositories_usage AFTER INSERT ON repositories FOR EACH ROW EXECUTE FUNCTION repository_usage_create();

-- Inserts and deletes are recorded per statement: one delta row per repository a statement changed.
CREATE FUNCTION repository_usage_artifacts_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO repository_usage_delta (repository_id, artifacts, bytes)
    SELECT repository_id, count(*), sum(size) FROM new_rows GROUP BY repository_id;
    RETURN NULL;
END $$;
CREATE FUNCTION repository_usage_artifacts_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO repository_usage_delta (repository_id, artifacts, bytes)
    SELECT repository_id, -count(*), -sum(size) FROM old_rows GROUP BY repository_id;
    RETURN NULL;
END $$;
-- Only an overwrite changes an artifact's size; download counts, holds and touches update other columns and
-- skip this trigger. A row moved to another repository moves its count too.
CREATE FUNCTION repository_usage_artifacts_resize() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.repository_id = NEW.repository_id THEN
        INSERT INTO repository_usage_delta (repository_id, bytes) VALUES (NEW.repository_id, NEW.size - OLD.size);
    ELSE
        INSERT INTO repository_usage_delta (repository_id, artifacts, bytes)
        VALUES (OLD.repository_id, -1, -OLD.size), (NEW.repository_id, 1, NEW.size);
    END IF;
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
    INSERT INTO repository_usage_delta (repository_id, trash_items, trash_bytes)
    SELECT repository_id, count(*), sum(size) FROM new_rows GROUP BY repository_id;
    RETURN NULL;
END $$;
CREATE FUNCTION repository_usage_trash_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO repository_usage_delta (repository_id, trash_items, trash_bytes)
    SELECT repository_id, -count(*), -sum(size) FROM old_rows GROUP BY repository_id;
    RETURN NULL;
END $$;
CREATE TRIGGER trash_usage_insert AFTER INSERT ON trash REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION repository_usage_trash_insert();
CREATE TRIGGER trash_usage_delete AFTER DELETE ON trash REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION repository_usage_trash_delete();

-- The usage of existing repositories. The triggers above hold off writes until this migration commits, so no
-- change is counted twice or missed.
INSERT INTO repository_usage (repository_id, artifacts, bytes, trash_items, trash_bytes)
SELECT r.id, coalesce(a.n, 0), coalesce(a.b, 0), coalesce(t.n, 0), coalesce(t.b, 0)
FROM repositories r
LEFT JOIN (SELECT repository_id, count(*) AS n, sum(size) AS b FROM artifacts GROUP BY repository_id) a
    ON a.repository_id = r.id
LEFT JOIN (SELECT repository_id, count(*) AS n, sum(size) AS b FROM trash GROUP BY repository_id) t
    ON t.repository_id = r.id;
