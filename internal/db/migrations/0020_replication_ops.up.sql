-- SPDX-License-Identifier: Apache-2.0
-- Promotion and divergence management for cross-site replication (ADR 0018, docs/replication.md). Expand-only: nodes
-- of the previous release never read these columns, and the new ones have no default to fill in.
--
-- home_epoch is the epoch of the home's repository a replica last saw (repositories.replication_epoch at the home): a
-- home whose epoch is lower was superseded by a promotion, and the replica refuses it. home_fenced_seq is the seq of
-- the feed row the home wrote when it was fenced (NULL while it is not): a replica that has applied up to it holds
-- everything the home will ever write, and can be promoted without losing a change.
--
-- repositories.replication_superseded_epoch is the epoch of a promotion a peer confirmed for a repository homed here,
-- above its own: another site was promoted for it. A fenced home with one is not unfenced (that would make two
-- writable sites).
--
-- repositories.replication_pending_epoch, _peer and _at are a promotion a peer told a fenced home it is about to
-- commit (the first of two phases): it keeps the home from being unfenced until the peer confirms it (then
-- replication_superseded_epoch is set) or cancels it, or an administrator cancels it at the home once it is old
-- enough. replication_fenced_for is the peer a home was fenced for: the only one whose tells it takes.
--
-- repositories.replication_promoted is set when a replica is promoted: the include and exclude patterns it replicated
-- with, the paths whose changes it had parked (divergence still open), and the paths where it kept its own version
-- (resolved as replica). The old home, when it is demoted, lists its artifacts at those paths, and outside those
-- patterns, as divergence: the new home never had its versions of them. Until its old home confirms the promotion,
-- it also holds the promotion as the old home was told of it (tell).
--
-- resolution records how an administrator resolved a divergence entry: home (the home's version was taken), replica
-- (the replica's version was kept: the path is not converged again while the home holds home_digest), or discarded.

-- The replication tables are small, and adding nullable columns is instant; give up rather than queue behind a long
-- transaction, and retry on the next start.
SET LOCAL lock_timeout = '10s';

ALTER TABLE repositories
    ADD COLUMN replication_superseded_epoch bigint,
    ADD COLUMN replication_pending_epoch    bigint,
    ADD COLUMN replication_pending_peer     text,
    ADD COLUMN replication_pending_at       timestamptz,
    ADD COLUMN replication_fenced_for       text,
    ADD COLUMN replication_promoted         jsonb;

ALTER TABLE replication_replicas
    ADD COLUMN home_epoch      bigint,
    ADD COLUMN home_fenced_seq bigint;

ALTER TABLE replication_divergence
    ADD COLUMN resolution text CHECK (resolution IN ('home', 'replica', 'discarded'));

-- The paths whose replica version was kept, looked up for every path a replica converges.
CREATE INDEX replication_divergence_kept ON replication_divergence (repository_id, path)
    WHERE resolution = 'replica';
