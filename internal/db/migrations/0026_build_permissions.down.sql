-- SPDX-License-Identifier: Apache-2.0
DELETE FROM permission_grants WHERE everyone;
DELETE FROM permission_targets WHERE cardinality(repositories) = 0;
DROP INDEX permission_grants_everyone;
ALTER TABLE permission_grants DROP CONSTRAINT permission_grants_subject;
ALTER TABLE permission_grants ADD CONSTRAINT permission_grants_check CHECK ((user_id IS NULL) <> (group_id IS NULL));
ALTER TABLE permission_grants DROP COLUMN everyone;
ALTER TABLE permission_targets DROP COLUMN builds;
