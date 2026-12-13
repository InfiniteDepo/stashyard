-- SPDX-License-Identifier: Apache-2.0
-- Artifact properties (requirements §7, the annotate action): key/value labels on an artifact. They belong to the
-- artifact's content: replacing the content (an overwrite with different bytes) drops them, and deleting the
-- artifact deletes them.
CREATE TABLE artifact_properties (
    artifact_id bigint NOT NULL REFERENCES artifacts (id) ON DELETE CASCADE,
    key         text NOT NULL CHECK (key <> '' AND length(key) <= 128),
    value       text NOT NULL CHECK (length(value) <= 1024),
    PRIMARY KEY (artifact_id, key)
);
CREATE INDEX artifact_properties_key_value ON artifact_properties (key, value);

CREATE FUNCTION artifact_properties_reset() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM artifact_properties WHERE artifact_id = OLD.id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER artifact_properties_reset AFTER UPDATE OF blob_digest ON artifacts
    FOR EACH ROW WHEN (OLD.blob_digest IS DISTINCT FROM NEW.blob_digest)
    EXECUTE FUNCTION artifact_properties_reset();

-- A group's default API key lifetime (requirements §7.2), next to its maximum (token_max_lifetime).
ALTER TABLE groups ADD COLUMN token_default_lifetime interval;
