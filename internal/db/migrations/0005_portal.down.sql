-- SPDX-License-Identifier: Apache-2.0
DROP TABLE nodes;
ALTER TABLE trash DROP COLUMN uploaded_by;
ALTER TABLE artifacts DROP COLUMN uploaded_by;
