-- SPDX-License-Identifier: Apache-2.0
DROP TABLE replication_divergence;
DROP TABLE replication_replicas;
DROP TABLE replication_peer_cursors;
DROP TABLE replication_feed;
DROP TABLE replication_feed_state;
ALTER TABLE nodes DROP COLUMN features_build, DROP COLUMN features;
DROP INDEX repositories_replication_home;
DROP INDEX repositories_uid;
ALTER TABLE repositories DROP COLUMN replication_fenced_at, DROP COLUMN replication_home,
    DROP COLUMN replication_epoch, DROP COLUMN uid;
DROP TABLE replication_keys;
DROP TABLE replication_peers;
