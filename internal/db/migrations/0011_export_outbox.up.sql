-- SPDX-License-Identifier: Apache-2.0

-- The export outbox (docs/how-to/export-targets.md): one row per file change and export target of a generic local
-- repository, inserted in the transaction that commits the change, so no committed upload is ever left unexported.
-- Workers on any node claim due rows with FOR UPDATE SKIP LOCKED under a lease, like jobs. A row is deleted once
-- its export succeeds, and kept with state 'failed' after its last attempt until it is retried.
CREATE TABLE export_outbox (
    id            bigserial PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    -- The export target's name in the repository's configuration.
    target        text NOT NULL,
    path          text NOT NULL,
    op            text NOT NULL CHECK (op IN ('put', 'delete')),
    -- The content to copy (put only): it stays stored while the row exists (blob.ReferenceChecks).
    digest        text,
    size          bigint,
    content_type  text,
    state         text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'running', 'failed')),
    attempts      int NOT NULL DEFAULT 0,
    run_at        timestamptz NOT NULL DEFAULT now(),
    locked_by     text,
    locked_until  timestamptz,
    last_error    text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- Claiming: due rows, oldest first.
CREATE INDEX export_outbox_due ON export_outbox (run_at, id) WHERE state <> 'failed';
-- Changes of one file at one target are exported in order, and a newer one supersedes older ones.
CREATE INDEX export_outbox_file ON export_outbox (repository_id, target, path, id);
CREATE INDEX export_outbox_digest ON export_outbox (digest) WHERE digest IS NOT NULL;
