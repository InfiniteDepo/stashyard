-- SPDX-License-Identifier: Apache-2.0
-- Build info and promotion (ADR 0017): what a CI build produced and consumed, and where its artifacts were promoted.
CREATE TABLE builds (
    id           bigserial PRIMARY KEY,
    name         text NOT NULL,
    number       text NOT NULL,
    vcs_revision text NOT NULL DEFAULT '',
    vcs_url      text NOT NULL DEFAULT '',
    ci_url       text NOT NULL DEFAULT '',
    started_at   timestamptz,
    finished_at  timestamptz,
    properties   jsonb NOT NULL DEFAULT '{}',
    created_by   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    -- Set when the build is closed; a closed build's record no longer changes.
    closed_at    timestamptz,
    UNIQUE (name, number)
);
CREATE INDEX builds_created ON builds (created_at DESC, id DESC);

-- The artifacts a build produced, pinned to their content like a release's (artifacts.release_refs counts both).
CREATE TABLE build_artifacts (
    build_id      bigint NOT NULL REFERENCES builds (id) ON DELETE CASCADE,
    -- The repository holding the artifact; it cannot be deleted while a build references it.
    repository_id bigint NOT NULL REFERENCES repositories (id),
    path          text NOT NULL,
    blob_digest   text NOT NULL,
    size          bigint NOT NULL,
    PRIMARY KEY (build_id, repository_id, path)
);
CREATE INDEX build_artifacts_artifact ON build_artifacts (repository_id, path);
-- Blob garbage collection keeps every blob a build pins.
CREATE INDEX build_artifacts_blob ON build_artifacts (blob_digest);

-- What a build consumed, as reported: a record only, neither checked nor protected.
CREATE TABLE build_dependencies (
    build_id   bigint NOT NULL REFERENCES builds (id) ON DELETE CASCADE,
    repository text NOT NULL DEFAULT '',
    path       text NOT NULL,
    digest     text NOT NULL,
    PRIMARY KEY (build_id, repository, path)
);

-- Each promotion of a build: its artifacts copied or moved to a target repository, with a status.
CREATE TABLE build_promotions (
    id          bigserial PRIMARY KEY,
    build_id    bigint NOT NULL REFERENCES builds (id) ON DELETE CASCADE,
    -- The target repository's name at the time: the record outlives a renamed or deleted repository.
    target      text NOT NULL,
    status      text NOT NULL,
    mode        text NOT NULL CHECK (mode IN ('copy', 'move')),
    comment     text NOT NULL DEFAULT '',
    promoted_by text NOT NULL DEFAULT '',
    promoted_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (build_id, target, status, mode)
);

COMMENT ON COLUMN artifacts.release_refs IS 'virtual repository releases and builds referencing the artifact';
