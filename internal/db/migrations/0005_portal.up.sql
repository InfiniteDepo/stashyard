-- SPDX-License-Identifier: Apache-2.0
-- Portal support: who uploaded each artifact, the node registry behind the system page, and exception requests.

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

-- Exception requests: anyone who can read a repository may ask for an exception; a user with the scan-exception
-- permission approves (creating the exception) or rejects it.
CREATE TABLE vuln_exception_requests (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository   text NOT NULL,
    ecosystem    text NOT NULL DEFAULT '',
    name         text NOT NULL DEFAULT '',
    versions     text NOT NULL DEFAULT '',
    digest       text NOT NULL DEFAULT '',
    advisories   text[] NOT NULL DEFAULT '{}',
    rules        text[] NOT NULL DEFAULT '{}',
    reason       text NOT NULL CHECK (reason <> ''),
    requested_by text NOT NULL,
    expires_at   timestamptz NOT NULL,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    decided_by   text NOT NULL DEFAULT '',
    decided_at   timestamptz,
    note         text NOT NULL DEFAULT '',
    exception_id bigint REFERENCES vuln_exceptions (id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (name <> '' OR digest <> '')
);
CREATE INDEX vuln_exception_requests_pending ON vuln_exception_requests (id) WHERE status = 'pending';

-- Search matches substrings of paths and package URLs (ILIKE '%text%'). Trigram indexes make that fast. pg_trgm is a
-- trusted extension, but some managed services need it allow-listed first; without it, search still works by
-- scanning, so a refusal here is not an error.
DO $$
BEGIN
    CREATE EXTENSION IF NOT EXISTS pg_trgm;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'pg_trgm unavailable (%); artifact search will not use an index', SQLERRM;
END
$$;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
        CREATE INDEX artifacts_path_trgm ON artifacts USING gin (path gin_trgm_ops);
        CREATE INDEX artifacts_purl_trgm ON artifacts USING gin (purl gin_trgm_ops);
    END IF;
END
$$;
