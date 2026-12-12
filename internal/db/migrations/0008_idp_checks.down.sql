-- SPDX-License-Identifier: Apache-2.0
DROP TABLE idp_refresh_tokens;
ALTER TABLE users DROP COLUMN idp_confirmed_at, DROP COLUMN idp_rejected_at;
