#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Init script of the primary in the database failover stack (docker-compose.failover.yml), run once by the official
# image's entrypoint after initdb: it lets the standby connect for replication and makes commits synchronous, so a
# change a node acknowledged is on the standby too when it is promoted. Both take effect when the server starts.
set -eu

echo "host replication all all scram-sha-256" >>"$PGDATA/pg_hba.conf"
# Set last: on the init server a synchronous commit would wait for a standby that does not exist yet.
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "ALTER SYSTEM SET synchronous_standby_names = '*'"
