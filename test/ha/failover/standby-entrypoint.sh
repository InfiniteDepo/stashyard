#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Entrypoint of the streaming standby in the database failover stack (docker-compose.failover.yml). On first start
# it copies the primary with pg_basebackup, which writes standby.signal and primary_conninfo (-R) and creates a
# replication slot (-C), then starts PostgreSQL through the official image's entrypoint. It runs as the postgres
# user; PGUSER and PGPASSWORD name a role allowed to replicate.
set -eu

if [ ! -s "$PGDATA/PG_VERSION" ]; then
	# The primary's init server listens on its socket only; wait for the real one.
	until pg_isready -q -h "$PRIMARY_HOST"; do
		sleep 1
	done
	pg_basebackup -h "$PRIMARY_HOST" -D "$PGDATA" -X stream -C -S replica -R
	# The copy holds the primary's synchronous_standby_names: once promoted, this server has no standby of its own
	# to wait for.
	sed -i '/synchronous_standby_names/d' "$PGDATA/postgresql.auto.conf"
	chmod 700 "$PGDATA"
fi
# cluster_name is the application_name the primary sees this standby under.
exec docker-entrypoint.sh postgres -c cluster_name=replica
