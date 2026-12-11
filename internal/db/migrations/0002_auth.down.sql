-- SPDX-License-Identifier: Apache-2.0
DROP TABLE audit_log;
DROP TABLE sso_replay;
DROP TABLE ci_trust_rules;
DROP TABLE sessions;
DROP TABLE tokens;
DROP TABLE permission_grants;
DROP TABLE permission_targets;
DROP TABLE group_members;
ALTER TABLE users DROP CONSTRAINT users_owner_group;
DROP TABLE groups;
DROP TABLE users;
