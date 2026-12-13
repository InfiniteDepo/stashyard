-- SPDX-License-Identifier: Apache-2.0
-- Virtual repository releases (requirements §3.1): a named, immutable set of artifacts served through a virtual
-- repository, each pinned to its content. Referenced artifacts are protected from cleanup, deletion and
-- overwrites until the release is deleted.
CREATE TABLE virtual_releases (
    id            bigserial PRIMARY KEY,
    -- The virtual repository; it cannot be deleted while it has releases.
    repository_id bigint NOT NULL REFERENCES repositories (id),
    name          text NOT NULL,
    description   text NOT NULL DEFAULT '',
    created_by    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository_id, name)
);

CREATE TABLE virtual_release_artifacts (
    release_id    bigint NOT NULL REFERENCES virtual_releases (id) ON DELETE CASCADE,
    -- The member repository holding the artifact; it cannot be deleted while a release references it.
    repository_id bigint NOT NULL REFERENCES repositories (id),
    path          text NOT NULL,
    blob_digest   text NOT NULL,
    size          bigint NOT NULL,
    PRIMARY KEY (release_id, repository_id, path)
);
CREATE INDEX virtual_release_artifacts_artifact ON virtual_release_artifacts (repository_id, path);
-- Blob garbage collection keeps every blob a release pins.
CREATE INDEX virtual_release_artifacts_blob ON virtual_release_artifacts (blob_digest);

-- How many releases reference each artifact. Like legal_hold it is a column of the row itself, so a delete or an
-- overwrite racing a new release re-reads it under the row lock and never removes a referenced artifact.
ALTER TABLE artifacts ADD COLUMN release_refs integer NOT NULL DEFAULT 0 CHECK (release_refs >= 0);
