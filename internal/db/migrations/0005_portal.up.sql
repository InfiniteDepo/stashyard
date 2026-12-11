-- SPDX-License-Identifier: Apache-2.0
-- Portal support: who uploaded each artifact, and the node registry behind the system page.

ALTER TABLE artifacts ADD COLUMN uploaded_by text;
ALTER TABLE trash ADD COLUMN uploaded_by text;

-- One row per node, refreshed by a heartbeat. Rows of nodes gone for a day are removed.
CREATE TABLE nodes (
    id         text PRIMARY KEY,
    version    text NOT NULL,
    commit     text NOT NULL,
    started_at timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL DEFAULT now()
);
