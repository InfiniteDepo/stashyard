-- SPDX-License-Identifier: Apache-2.0
-- Cleanup and retention (requirements §3.1): legal holds, the trash, run history and per-repository schedules.

ALTER TABLE artifacts ADD COLUMN legal_hold boolean NOT NULL DEFAULT false;
CREATE INDEX artifacts_legal_hold ON artifacts (repository_id) WHERE legal_hold;

-- Soft-deleted artifacts, restorable until expires_at. The blob stays referenced (and so is not collected) while
-- its trash row exists.
CREATE TABLE trash (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id      bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    path               text NOT NULL,
    blob_digest        text NOT NULL REFERENCES blobs (digest),
    size               bigint NOT NULL,
    content_type       text NOT NULL,
    metadata           jsonb NOT NULL,
    purl               text,
    licenses           text[] NOT NULL DEFAULT '{}',
    published_at       timestamptz,
    created_at         timestamptz NOT NULL,
    updated_at         timestamptz NOT NULL,
    last_downloaded_at timestamptz,
    download_count     bigint NOT NULL DEFAULT 0,
    deleted_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL,
    deleted_by         text NOT NULL,
    rule               text NOT NULL DEFAULT '',
    run_id             bigint
);
CREATE INDEX trash_repository_path ON trash (repository_id, path, id);
CREATE INDEX trash_expires_at ON trash (expires_at);
CREATE INDEX trash_blob_digest ON trash (blob_digest);

CREATE TABLE cleanup_runs (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    trigger       text NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    actor         text NOT NULL,
    state         text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'succeeded', 'failed')),
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    deleted       int NOT NULL DEFAULT 0,
    trashed       int NOT NULL DEFAULT 0,
    skipped       int NOT NULL DEFAULT 0,
    bytes         bigint NOT NULL DEFAULT 0,
    error         text NOT NULL DEFAULT ''
);
CREATE INDEX cleanup_runs_repository ON cleanup_runs (repository_id, id);

-- The next scheduled run of each repository with an enabled policy. spec is the schedule it was computed from, so
-- a changed schedule is noticed.
CREATE TABLE cleanup_schedules (
    repository_id bigint PRIMARY KEY REFERENCES repositories (id) ON DELETE CASCADE,
    spec          text NOT NULL,
    next_run_at   timestamptz NOT NULL
);
