-- SPDX-License-Identifier: Apache-2.0
-- Core schema: content-addressed blobs, repositories, artifacts, the job queue and schedules.

-- One row per stored blob (ADR 0005). touched_at is bumped by every commit that references the blob; garbage
-- collection only deletes blobs untouched for longer than the grace period and referenced by nothing.
CREATE TABLE blobs (
    digest     text PRIMARY KEY CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    size       bigint NOT NULL CHECK (size >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    touched_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX blobs_touched_at ON blobs (touched_at);

CREATE TABLE repositories (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    format      text NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('local', 'remote', 'virtual')),
    description text NOT NULL DEFAULT '',
    config      jsonb NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Ordered members of a virtual repository. A repository cannot be deleted while a virtual repository uses it.
CREATE TABLE virtual_members (
    virtual_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    member_id  bigint NOT NULL REFERENCES repositories (id) ON DELETE RESTRICT,
    position   int NOT NULL,
    PRIMARY KEY (virtual_id, member_id),
    UNIQUE (virtual_id, position),
    CHECK (virtual_id <> member_id)
);

-- A file at a path in a repository. Committing the row makes the artifact visible on every node (ADR 0004).
CREATE TABLE artifacts (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id      bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    path               text NOT NULL CHECK (path <> '' AND length(path) <= 1024),
    blob_digest        text NOT NULL REFERENCES blobs (digest),
    size               bigint NOT NULL CHECK (size >= 0),
    content_type       text NOT NULL DEFAULT 'application/octet-stream',
    metadata           jsonb NOT NULL DEFAULT '{}',
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    last_downloaded_at timestamptz,
    download_count     bigint NOT NULL DEFAULT 0,
    UNIQUE (repository_id, path)
);
CREATE INDEX artifacts_blob_digest ON artifacts (blob_digest);

-- Background jobs, claimed with FOR UPDATE SKIP LOCKED and held with a lease (ADR 0006).
CREATE TABLE jobs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}',
    unique_key   text,
    state        text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'succeeded', 'failed')),
    run_at       timestamptz NOT NULL DEFAULT now(),
    attempts     int NOT NULL DEFAULT 0,
    max_attempts int NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
    locked_by    text,
    locked_until timestamptz,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz
);
-- At most one queued or running job per unique key, e.g. one cleanup run per repository.
CREATE UNIQUE INDEX jobs_unique_active ON jobs (unique_key)
    WHERE unique_key IS NOT NULL AND state IN ('queued', 'running');
CREATE INDEX jobs_ready ON jobs (run_at) WHERE state = 'queued';
CREATE INDEX jobs_lease ON jobs (locked_until) WHERE state = 'running';
CREATE INDEX jobs_finished ON jobs (finished_at) WHERE state IN ('succeeded', 'failed');

-- Periodic tasks. Whichever node advances next_run_at first enqueues the job, so each period runs once.
CREATE TABLE schedules (
    name        text PRIMARY KEY,
    next_run_at timestamptz NOT NULL DEFAULT now()
);
