-- SPDX-License-Identifier: Apache-2.0
ALTER TABLE artifacts DROP COLUMN release_refs;
DROP TABLE virtual_release_artifacts;
DROP TABLE virtual_releases;
