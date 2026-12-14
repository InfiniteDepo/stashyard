-- SPDX-License-Identifier: Apache-2.0
ALTER TABLE artifacts DROP COLUMN local_hold;
ALTER TABLE replication_peers DROP COLUMN ca_cert;
ALTER TABLE replication_peers DROP COLUMN sealed_next_link_key;
ALTER TABLE replication_replicas DROP COLUMN reconciled_at, DROP COLUMN oldest_unapplied_at, DROP COLUMN lag_events,
    DROP COLUMN home_warning, DROP COLUMN last_fingerprint, DROP COLUMN last_seq;
