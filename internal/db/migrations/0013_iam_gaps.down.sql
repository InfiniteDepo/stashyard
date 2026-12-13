-- SPDX-License-Identifier: Apache-2.0
ALTER TABLE tokens DROP COLUMN known_networks;
ALTER TABLE groups DROP COLUMN token_default_lifetime;
DROP TRIGGER artifact_properties_reset ON artifacts;
DROP FUNCTION artifact_properties_reset();
DROP TABLE artifact_properties;
