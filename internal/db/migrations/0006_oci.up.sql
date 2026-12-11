-- SPDX-License-Identifier: Apache-2.0
-- Container registry support: resumable chunked uploads (the registry API's PATCH uploads), the index behind the OCI
-- referrers API, and image content scans.

-- One row per upload in progress. Each chunk is a committed blob listed in parts, so any node can take the next
-- chunk; blob garbage collection treats the listed blobs as referenced.
CREATE TABLE upload_sessions (
    id            text PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    scope         text NOT NULL,
    parts         jsonb NOT NULL DEFAULT '[]',
    size          bigint NOT NULL DEFAULT 0,
    started_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX upload_sessions_updated ON upload_sessions (updated_at);

-- Manifests that name a subject (signatures, SBOMs, attestations), found by the referrers API.
CREATE INDEX artifacts_subject ON artifacts (repository_id, (metadata->>'subject')) WHERE metadata ? 'subject';

-- The latest content scan of each image manifest, by digest: shared by every repository holding the image.
CREATE TABLE image_scans (
    digest     text PRIMARY KEY,
    scanner    text NOT NULL,
    findings   jsonb NOT NULL DEFAULT '[]',
    scanned_at timestamptz NOT NULL DEFAULT now(),
    -- The last failed background rescan, which delays the next one.
    attempted_at timestamptz
);
