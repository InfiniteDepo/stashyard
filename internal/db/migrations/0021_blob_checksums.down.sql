-- SPDX-License-Identifier: Apache-2.0
DROP INDEX blobs_md5;
DROP INDEX blobs_sha1;
ALTER TABLE blobs DROP COLUMN md5, DROP COLUMN sha1;
