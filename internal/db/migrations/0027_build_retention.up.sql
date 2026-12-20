-- SPDX-License-Identifier: Apache-2.0
-- Build retention (ADR 0022): run history, shaped like cleanup_runs, and the next scheduled run. The setting itself
-- is the buildRetention row of settings.

CREATE TABLE build_retention_runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    trigger     text NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    actor       text NOT NULL,
    state       text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'succeeded', 'failed')),
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    builds      int NOT NULL DEFAULT 0,
    deleted     int NOT NULL DEFAULT 0,
    trashed     int NOT NULL DEFAULT 0,
    skipped     int NOT NULL DEFAULT 0,
    bytes       bigint NOT NULL DEFAULT 0,
    error       text NOT NULL DEFAULT ''
);

-- One row while a retention setting exists. spec is the schedule it was computed from, so a change is noticed.
CREATE TABLE build_retention_schedule (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    spec        text NOT NULL,
    next_run_at timestamptz NOT NULL
);
