-- SPDX-License-Identifier: Apache-2.0
DROP TABLE scim_tokens;
DROP TRIGGER group_members_keep_sources ON group_members;
DROP FUNCTION group_members_keep_sources();
DROP TRIGGER group_members_sources ON group_members;
DROP FUNCTION group_members_sources();
DELETE FROM group_members WHERE origin = 'scim';
ALTER TABLE group_members DROP CONSTRAINT group_members_origin_check;
ALTER TABLE group_members ADD CONSTRAINT group_members_origin_check CHECK (origin IN ('manual', 'sso'));
ALTER TABLE group_members DROP COLUMN sources;
DROP INDEX groups_scim_display_name;
ALTER TABLE groups DROP CONSTRAINT groups_scim_link, DROP COLUMN scim_provider, DROP COLUMN scim_display_name,
    DROP COLUMN scim_external_id, DROP COLUMN scim_created;
DROP INDEX tokens_disabled_at;
ALTER TABLE tokens DROP COLUMN disabled_at;
DROP TABLE scim_user_aliases;
DROP INDEX users_unbound_scim_external_id;
DROP INDEX users_scim_idp_user_name;
DROP INDEX users_idp_user_name;
DROP INDEX users_source_lower_external_id;
ALTER TABLE users DROP COLUMN scim_provider, DROP COLUMN scim_external_id, DROP COLUMN scim_user_name,
    DROP COLUMN idp_user_name, DROP COLUMN idp_subject_ids, DROP COLUMN scim_disabled_at, DROP COLUMN scim_deleted_at,
    DROP COLUMN scim_inactive_requested_at;
-- Usernames created under the wider rule stay; NOT VALID keeps them while refusing new ones.
ALTER TABLE users DROP CONSTRAINT users_username_check;
ALTER TABLE users ADD CONSTRAINT users_username_check CHECK (username ~ '^[a-z0-9][a-z0-9._@-]{0,127}$') NOT VALID;
