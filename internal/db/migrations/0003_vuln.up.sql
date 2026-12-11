-- SPDX-License-Identifier: Apache-2.0
-- Vulnerability gate (ADR 0012): advisories imported from OSV, package coordinates of artifacts, the latest
-- evaluation of each artifact, exceptions and the log of blocked and reported downloads.

-- Package coordinates a format records for an artifact, as a package URL, with optional license and publish time
-- for the license and minimum-age rules.
ALTER TABLE artifacts
    ADD COLUMN purl         text,
    ADD COLUMN licenses     text[] NOT NULL DEFAULT '{}',
    ADD COLUMN published_at timestamptz;
CREATE INDEX artifacts_purl ON artifacts (repository_id, id) WHERE purl IS NOT NULL;

CREATE TABLE vuln_advisories (
    id         text PRIMARY KEY,
    aliases    text[] NOT NULL DEFAULT '{}',
    summary    text NOT NULL DEFAULT '',
    severity   text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    score      real NOT NULL DEFAULT 0,
    published  timestamptz,
    modified   timestamptz NOT NULL,
    refs       text[] NOT NULL DEFAULT '{}'
);

-- One row per affected package of an advisory. feed is the OSV export it came from ("npm", "Debian"), so a
-- refresh can replace exactly what that feed provided.
CREATE TABLE vuln_affected (
    feed        text NOT NULL,
    advisory_id text NOT NULL REFERENCES vuln_advisories (id) ON DELETE CASCADE,
    ecosystem   text NOT NULL,
    name        text NOT NULL,
    data        jsonb NOT NULL
);
CREATE INDEX vuln_affected_package ON vuln_affected (name, ecosystem);
CREATE INDEX vuln_affected_feed ON vuln_affected (feed);
CREATE INDEX vuln_affected_advisory ON vuln_affected (advisory_id);

-- State of each feed, for conditional downloads and the status page.
CREATE TABLE vuln_feeds (
    feed         text PRIMARY KEY,
    etag         text NOT NULL DEFAULT '',
    advisories   integer NOT NULL DEFAULT 0,
    refreshed_at timestamptz,
    checked_at   timestamptz,
    error        text NOT NULL DEFAULT ''
);

-- generation increases whenever advisories change; evaluations older than it are redone.
CREATE TABLE vuln_state (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    generation bigint NOT NULL DEFAULT 0
);
INSERT INTO vuln_state DEFAULT VALUES;

-- The latest evaluation of each artifact with coordinates, for reports. Blocking does not read it: downloads are
-- checked live against the advisories.
CREATE TABLE artifact_vulns (
    artifact_id  bigint PRIMARY KEY REFERENCES artifacts (id) ON DELETE CASCADE,
    purl         text NOT NULL,
    generation   bigint NOT NULL,
    max_severity text NOT NULL,
    findings     jsonb NOT NULL,
    evaluated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE vuln_exceptions (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- A repository name, or '*' for every repository (admins only).
    repository    text NOT NULL,
    ecosystem     text NOT NULL DEFAULT '',
    name          text NOT NULL DEFAULT '',
    -- A version constraint such as ">=1.2, <1.4", an exact version, or '' for every version.
    versions      text NOT NULL DEFAULT '',
    digest        text NOT NULL DEFAULT '',
    -- Accepted advisory ids or aliases; '*' accepts every advisory.
    advisories    text[] NOT NULL DEFAULT '{}',
    -- Waived rules besides vulnerabilities: 'license', 'min-age'.
    rules         text[] NOT NULL DEFAULT '{}',
    reason        text NOT NULL CHECK (reason <> ''),
    approver      text NOT NULL,
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (name <> '' OR digest <> '')
);
CREATE INDEX vuln_exceptions_package ON vuln_exceptions (name, ecosystem);

-- Downloads the gate blocked, or would have blocked in report-only mode.
CREATE TABLE vuln_events (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    repository  text NOT NULL,
    path        text NOT NULL,
    purl        text NOT NULL DEFAULT '',
    outcome     text NOT NULL CHECK (outcome IN ('blocked', 'reported')),
    severity    text NOT NULL DEFAULT 'unknown',
    advisories  text[] NOT NULL DEFAULT '{}',
    rules       text[] NOT NULL DEFAULT '{}',
    actor       text NOT NULL DEFAULT '',
    ip          text NOT NULL DEFAULT ''
);
CREATE INDEX vuln_events_at ON vuln_events (at);
CREATE INDEX vuln_events_repository ON vuln_events (repository, at);
