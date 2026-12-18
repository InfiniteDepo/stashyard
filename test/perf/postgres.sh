#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Starts a throwaway PostgreSQL for the performance tests on 127.0.0.1:55432 (the same address and dummy
# credentials as test/services/up.sh, without its object stores) and waits until it accepts connections:
#
#   test/perf/postgres.sh
#   export STASHYARD_TEST_DATABASE_URL='postgres://stashyard:stashyard@127.0.0.1:55432/stashyard?sslmode=disable'
#
# PERF_PG_TMPFS=1 puts the data directory on a RAM disk (tmpfs), as Performance smoke does: PostgreSQL still syncs
# its WAL on commit (fsync stays on), but the sync costs no disk time, so the test measures Stashyard's own work.
set -eu
name=${PREFIX:-sy}-perf-pg
data=/var/lib/postgresql/data
set --
if [ "${PERF_PG_TMPFS:-}" = 1 ]; then
	set -- --tmpfs "$data:rw"
fi
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" -p 127.0.0.1:55432:5432 "$@" \
	-e POSTGRES_USER=stashyard -e POSTGRES_PASSWORD=stashyard -e POSTGRES_DB=stashyard \
	postgres:16-alpine -c max_connections=200 >/dev/null
# The image restarts the server once after initializing it: wait for a real query to succeed.
for _ in $(seq 60); do
	if docker exec "$name" psql -U stashyard -h 127.0.0.1 -c 'SELECT 1' >/dev/null 2>&1; then
		if [ "${PERF_PG_TMPFS:-}" = 1 ]; then
			fs=$(docker exec "$name" stat -f -c %T "$data")
			if [ "$fs" != tmpfs ]; then
				echo "PostgreSQL's data directory is on $fs, not tmpfs" >&2
				exit 1
			fi
			echo "PostgreSQL's data directory is on tmpfs; fsync is $(docker exec "$name" psql -U stashyard -h 127.0.0.1 -Atc 'SHOW fsync')"
		fi
		exit 0
	fi
	sleep 1
done
echo "PostgreSQL did not start" >&2
docker logs "$name" >&2
exit 1
