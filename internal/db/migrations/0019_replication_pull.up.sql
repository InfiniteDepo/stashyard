-- SPDX-License-Identifier: Apache-2.0
-- The replica side of cross-site replication (ADR 0018, docs/replication.md): where each replica's pull stands,
-- beyond what 0018 created. Expand-only: nodes of the previous release never read these columns.
--
-- last_seq and last_fingerprint name the last feed event the replica applied in the repository, which it sends with
-- every feed request: the home refuses the cursor (410) if it holds another event at that seq, which a database
-- restore that keeps the server's identity would cause. home_warning is what the replica found wrong at the home
-- (such as nodes that do not write the feed), shown in the status and alerted on. lag_events and oldest_unapplied_at
-- are the replica's lag as of its last pull, for the status every node serves. reconciled_at is when the replica
-- last compared itself with the home's snapshot.

-- The replication tables are small and only the puller writes them, and adding a column with a constant default is
-- instant; give up rather than queue behind a long transaction, and retry on the next start.
SET LOCAL lock_timeout = '10s';

ALTER TABLE replication_replicas
    ADD COLUMN last_seq            bigint,
    ADD COLUMN last_fingerprint    text,
    ADD COLUMN home_warning        text,
    ADD COLUMN lag_events          bigint NOT NULL DEFAULT 0,
    ADD COLUMN oldest_unapplied_at timestamptz,
    ADD COLUMN reconciled_at       timestamptz;

-- A peer's next link key during a rotation, sealed with the master key like sealed_link_key: values cross sites
-- sealed with the current key, and a replica also tries the next one, so a rotation needs no downtime.
ALTER TABLE replication_peers ADD COLUMN sealed_next_link_key text;

-- The certificate (PEM) a replica trusts for a peer's url instead of the system's roots: the home's own self-signed
-- certificate, or the CA that issued it. Public data, not sealed.
ALTER TABLE replication_peers ADD COLUMN ca_cert text;

-- A legal hold placed at a replica itself, rather than copied from its home (legal_hold alone). The puller's apply
-- checks it under the artifact's row lock, so a hold placed at the replica while a change of the home is being
-- applied either refuses that change (parked as divergence) or is placed after it, never lost. The home's changes
-- release only holds the home placed. A constant default needs no table rewrite.
ALTER TABLE artifacts ADD COLUMN local_hold boolean NOT NULL DEFAULT false;
