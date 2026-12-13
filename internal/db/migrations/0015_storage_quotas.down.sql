-- SPDX-License-Identifier: Apache-2.0
DROP TRIGGER trash_usage_delete ON trash;
DROP TRIGGER trash_usage_insert ON trash;
DROP TRIGGER artifacts_usage_resize ON artifacts;
DROP TRIGGER artifacts_usage_delete ON artifacts;
DROP TRIGGER artifacts_usage_insert ON artifacts;
DROP TRIGGER repositories_usage ON repositories;
DROP FUNCTION repository_usage_trash_delete();
DROP FUNCTION repository_usage_trash_insert();
DROP FUNCTION repository_usage_artifacts_resize();
DROP FUNCTION repository_usage_artifacts_delete();
DROP FUNCTION repository_usage_artifacts_insert();
DROP FUNCTION repository_usage_create();
DROP TABLE repository_usage_delta;
DROP TABLE repository_usage;
