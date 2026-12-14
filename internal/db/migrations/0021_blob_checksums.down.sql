-- SPDX-License-Identifier: Apache-2.0
DROP TABLE blob_checksum_failures;
DROP TABLE blob_checksum_state;
ALTER TABLE blobs DROP COLUMN md5, DROP COLUMN sha1;
