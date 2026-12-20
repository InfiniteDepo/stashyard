-- SPDX-License-Identifier: Apache-2.0
--
-- Build-name permissions (ADR 0022): a permission target also lists build-name patterns its grants apply to, and a
-- grant may name every signed-in user (everyone) instead of a user or a group. The target default-builds grants
-- every signed-in user read, deploy, annotate (promote) and delete on all build names, so builds work as they did
-- before, under the artifact rules alone; administrators narrow or delete it.
--
-- A target an administrator already named default-builds is not changed (an everyone grant would also cover its
-- repositories): the migration stops, and the node with it, until that target is renamed.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM permission_targets WHERE name = 'default-builds') THEN
        RAISE EXCEPTION 'a permission target named "default-builds" already exists: rename it, then upgrade again';
    END IF;
END
$$;

ALTER TABLE permission_targets ADD COLUMN builds text[] NOT NULL DEFAULT '{}';

ALTER TABLE permission_grants ADD COLUMN everyone boolean NOT NULL DEFAULT false;
ALTER TABLE permission_grants DROP CONSTRAINT permission_grants_check;
ALTER TABLE permission_grants ADD CONSTRAINT permission_grants_subject
    CHECK (num_nonnulls(user_id, group_id) + everyone::int = 1);
CREATE UNIQUE INDEX permission_grants_everyone ON permission_grants (target_id) WHERE everyone;

WITH t AS (
    INSERT INTO permission_targets (name, repositories, builds) VALUES ('default-builds', '{}', '{**}')
    RETURNING id
)
INSERT INTO permission_grants (target_id, everyone, actions) SELECT id, true, '{read,deploy,annotate,delete}' FROM t;
