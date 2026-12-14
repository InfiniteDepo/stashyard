-- SPDX-License-Identifier: Apache-2.0
DROP INDEX replication_divergence_kept;
ALTER TABLE replication_divergence DROP COLUMN resolution;
ALTER TABLE replication_replicas DROP COLUMN home_fenced_seq, DROP COLUMN home_epoch;
ALTER TABLE repositories DROP COLUMN replication_promoted, DROP COLUMN replication_superseded_epoch,
    DROP COLUMN replication_pending_epoch, DROP COLUMN replication_pending_peer, DROP COLUMN replication_pending_at,
    DROP COLUMN replication_fenced_for;
