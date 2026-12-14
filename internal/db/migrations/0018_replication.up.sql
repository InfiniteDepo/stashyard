-- SPDX-License-Identifier: Apache-2.0
-- Cross-site replication (ADR 0018, docs/replication.md). A repository's home site writes every change of a
-- repository with replication enabled to replication_feed, in the transaction that commits it; a leader-only
-- sequencer stamps the rows with a gap-free seq in commit order; peers holding a replication key (syr_...) pull the
-- feed, current records and blobs, and report how far they got. Expand-only: nodes of the previous release ignore
-- every table and column here, and what they write gets the defaults below.
--
-- The tables and columns for the replica side (replication_replicas, replication_divergence, the peers' url, sealed
-- key and link key, repositories.replication_home) are created here so that the later steps of #41 need no
-- migration of their own; until they ship, nothing writes them.

-- Adding uid rewrites repositories (a volatile default) under a lock that stops uploads until this migration commits.
-- The table is small; give up rather than queue behind long transactions, and retry on the next start.
SET LOCAL lock_timeout = '10s';

CREATE TABLE replication_peers (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    description     text NOT NULL DEFAULT '' CHECK (length(description) <= 500),
    -- The peer's base URL, to pull the repositories whose home it is; NULL for a peer that only pulls from this site.
    url             text,
    -- The replication key this site presents to the peer, sealed with the master key (secret.Box).
    sealed_key      text,
    -- The 32-byte link key agreed at pairing, sealed with the master key: sealed values (format signing keys) are
    -- re-sealed with it to cross sites, so each site keeps its own master key.
    sealed_link_key text,
    -- Optional mTLS: the SHA-256 fingerprint (hex) of the certificate the peer must present.
    cert_sha256     text CHECK (cert_sha256 ~ '^[0-9a-f]{64}$'),
    created_by      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    -- When the peer last called the replication API of this site (written at most once a minute).
    last_contact_at timestamptz
);

-- Replication keys: the credential a peer presents to this site's replication API (/api/replication/v1), and
-- nowhere else. Only a SHA-256 hash is stored. A key reads only the repositories that grant its peer
-- (local.replication.peers).
CREATE TABLE replication_keys (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    peer_id      bigint NOT NULL REFERENCES replication_peers (id) ON DELETE CASCADE,
    name         text NOT NULL CHECK (name <> '' AND length(name) <= 128),
    hash         bytea NOT NULL UNIQUE,
    hint         text NOT NULL,
    created_by   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz,
    -- The address the key was last used from: use from a new one is audited.
    last_used_ip text
);
CREATE INDEX replication_keys_peer ON replication_keys (peer_id);

ALTER TABLE repositories
    -- A stable identity: a name can be reused after a delete and a create, and a peer must not take the new
    -- repository for the old one.
    ADD COLUMN uid               uuid NOT NULL DEFAULT gen_random_uuid(),
    -- Raised when the repository's home moves to another site (promotion): changes from a lower epoch are refused.
    ADD COLUMN replication_epoch bigint NOT NULL DEFAULT 1 CHECK (replication_epoch > 0),
    -- The peer that is the repository's home when this site holds a replica of it; NULL when this site is its home.
    ADD COLUMN replication_home  bigint REFERENCES replication_peers (id),
    -- When the home was fenced (made read-only) to promote a replica elsewhere.
    ADD COLUMN replication_fenced_at timestamptz;
CREATE UNIQUE INDEX repositories_uid ON repositories (uid);

-- What each node's build supports, written with its heartbeat: replication may be turned on for a repository only
-- once every live node writes the feed. A node of an earlier release leaves features empty, and if it takes over a
-- row a newer build wrote, it changes version or commit, so features_build no longer matches and its features do not
-- count.
ALTER TABLE nodes
    ADD COLUMN features       text[] NOT NULL DEFAULT '{}',
    ADD COLUMN features_build text NOT NULL DEFAULT '';
CREATE INDEX repositories_replication_home ON repositories (replication_home) WHERE replication_home IS NOT NULL;

-- The feed's identity, epoch and the last seq the sequencer handed out. One row. epoch is raised by a fence. feed_id
-- names this run of seqs; peers compare it with what they saw before. A database restored from a backup, or a
-- failover to a standby that had not received every commit, brings back this row as it was, and the seqs after it
-- would be handed out again for other changes: so the sequencer records the PostgreSQL server the feed runs on
-- (pg_control_system()'s system identifier, the WAL timeline, the database's OID) and, when it takes the lead on a
-- server that does not match, starts a new feed_id and drops every peer cursor, so every peer resyncs from a snapshot.
-- A NULL part is one the database role could not read (pg_control_system() may be restricted on managed services):
-- that part is not checked. A logical dump restored into the same database (pg_restore --clean) is not detected.
CREATE TABLE replication_feed_state (
    singleton    boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    feed_id      uuid NOT NULL DEFAULT gen_random_uuid(),
    epoch        bigint NOT NULL DEFAULT 1 CHECK (epoch > 0),
    last_seq     bigint NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    pg_system_id bigint,
    pg_timeline  bigint,
    pg_database  bigint
);
INSERT INTO replication_feed_state DEFAULT VALUES;

-- One row per change of a repository with replication enabled, written in the transaction that commits the change.
-- id follows insert order, which is not commit order: a transaction that started first can commit last. Peers
-- therefore page by seq, which the sequencer stamps (NULL until then) in the order rows become visible, without
-- gaps. No foreign key: the rows of a deleted repository, its delete among them, stay until every peer has them.
CREATE TABLE replication_feed (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    seq              bigint UNIQUE,
    repository_uid   uuid NOT NULL,
    repository       text NOT NULL,
    repository_epoch bigint NOT NULL,
    -- artifact.put, artifact.delete, artifact.update (hold, properties, metadata), repository.update,
    -- repository.delete. Peers stop at a type they do not know.
    type             text NOT NULL,
    path             text NOT NULL DEFAULT '',
    digest           text,
    size             bigint,
    -- The peers the repository granted when the change was made: after the repository is deleted, a peer reads only
    -- the remaining rows that name it.
    peers            text[] NOT NULL DEFAULT '{}',
    created_at       timestamptz NOT NULL DEFAULT now(),
    sequenced_at     timestamptz
);
CREATE INDEX replication_feed_unsequenced ON replication_feed (id) WHERE seq IS NULL;
CREATE INDEX replication_feed_repository_seq ON replication_feed (repository_uid, seq) WHERE seq IS NOT NULL;
CREATE INDEX replication_feed_created ON replication_feed (created_at) WHERE seq IS NOT NULL;
-- A deleted repository is found by name through its last rows.
CREATE INDEX replication_feed_repository ON replication_feed (repository, id);

-- A peer's cursor in a repository's feed: how far it has read (acked_seq, reported on each pull, never lowered) and
-- the lowest cursor it may still send (floor_seq). A peer gets a cursor only by starting a snapshot of the
-- repository, while the repository grants it, and loses it when the grant ends (replication turned off, the peer
-- removed from local.replication.peers, the peer deleted): changes made meanwhile are not in its feed, so a peer
-- without a cursor is sent to a snapshot and never takes up an old cursor across the gap. Retention deletes a row
-- only once every cursor of its repository has read it, or by age; either raises floor_seq to the highest seq
-- deleted, so a cursor below a deleted row resyncs instead of skipping it.
CREATE TABLE replication_peer_cursors (
    peer_id        bigint NOT NULL REFERENCES replication_peers (id) ON DELETE CASCADE,
    repository_uid uuid NOT NULL,
    acked_seq      bigint NOT NULL DEFAULT 0,
    floor_seq      bigint NOT NULL DEFAULT 0,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (peer_id, repository_uid)
);
CREATE INDEX replication_peer_cursors_repository ON replication_peer_cursors (repository_uid);

-- The replica side: one row per repository this site replicates from its home (repositories.replication_home), with
-- where the pull stands. Configuration lives in the repository's definition; this is state only.
CREATE TABLE replication_replicas (
    repository_id   bigint PRIMARY KEY REFERENCES repositories (id) ON DELETE CASCADE,
    -- The repository at the home: its name, and its uid once seen (a different uid means it was deleted and created
    -- again there).
    home_repository text NOT NULL,
    home_uid        uuid,
    state           text NOT NULL DEFAULT 'backfill'
        CHECK (state IN ('backfill', 'live', 'diverged', 'stalled', 'paused')),
    -- The feed the cursor belongs to; a different feed_id, or a lower epoch, sets the state to diverged.
    feed_id         uuid,
    epoch           bigint,
    -- The last seq applied, and while backfilling, the head recorded before the snapshot and the last path copied.
    cursor          bigint NOT NULL DEFAULT 0,
    backfill_head   bigint,
    backfill_after  text,
    -- The home's head at the last pull, and when it was read: lag in events and in time.
    home_head       bigint,
    last_contact_at timestamptz,
    last_applied_at timestamptz,
    last_error      text,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- Changes a replica did not apply because they conflict with its own state (a legal hold placed at the replica, a
-- digest that did not verify), and the writes an old home made after its last acknowledged seq once it was fenced,
-- for an admin to reconcile.
CREATE TABLE replication_divergence (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    path          text NOT NULL DEFAULT '',
    reason        text NOT NULL,
    home_seq      bigint,
    home_digest   text,
    local_digest  text,
    details       jsonb NOT NULL DEFAULT '{}',
    detected_at   timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz,
    resolved_by   text
);
CREATE INDEX replication_divergence_open ON replication_divergence (repository_id, path) WHERE resolved_at IS NULL;
