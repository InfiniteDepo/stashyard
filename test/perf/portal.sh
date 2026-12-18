#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The portal's performance budget (docs/performance.md, "Portal"): starts a node with the portal built in on the
# 100,000-file fixture of TestPerfServerPaths (test/perf/seed.sql), then loads its main pages in Playwright's
# Chromium, each cold and many times, and fails when a page's p95 is over its bound (web/perf/budget.json).
#
#   make build                 # bin/stashyard with the portal embedded
#   test/perf/portal.sh
#
# PostgreSQL's data is on a RAM disk (PERF_PG_TMPFS=1, test/perf/postgres.sh), and so should the node's blobs be
# (TMPDIR), as in Performance smoke: the page timings then measure the server and the portal, not the runner's disk.
#
# Settings (environment):
#   PORTAL_PERF_FILES   files in the generic repository (default 100000, in folders of 1,000)
#   PORTAL_PERF_RUNS    loads of each page (default 20, after one warm-up load that is not counted)
#   PORTAL_PERF_PROFILE desktop (default: no throttling, the bounds CI gates on) or throttled (a mid-range phone
#                       on a fast 4G network, checked against LCP 2.5 s)
#   PLAYWRIGHT          how to run Playwright from web/ (default "npx playwright"), such as a container with
#                       --network host where Node is not installed
#   PORTAL_PERF_OUT     where the measurements go as JSON (default web/perf-results/portal.json)
#   PORTAL_PERF_BIN     the node's binary (default bin/stashyard), such as another release's to compare with
set -euo pipefail
cd "$(dirname "$0")/../.."

bin=${PORTAL_PERF_BIN:-bin/stashyard}
if [ ! -x "$bin" ]; then
	echo "$bin is missing: run make build first (the portal must be built into it)" >&2
	exit 1
fi
if [ -z "${PORTAL_PERF_BIN:-}" ] && ! [ -f internal/portal/dist/index.html ]; then
	echo "internal/portal/dist has no portal build: run make build" >&2
	exit 1
fi

files=${PORTAL_PERF_FILES:-100000}
addr=127.0.0.1:18090
url=http://$addr
admin=perf-admin
password=perf-portal-password # a throwaway node on the loopback address, removed at the end
pg=${PREFIX:-sy}-perf-pg
db='postgres://stashyard:stashyard@127.0.0.1:55432/stashyard?sslmode=disable'

PERF_PG_TMPFS=1 test/perf/postgres.sh
data=$(mktemp -d "${TMPDIR:-/tmp}/portal-perf.XXXXXX")
log=$data/stashyard.log
node=
cleanup() {
	if [ -n "$node" ]; then
		kill "$node" 2>/dev/null || true
		wait "$node" 2>/dev/null || true
	fi
	if [ "${KEEP_PERF_DATA:-}" != 1 ]; then
		rm -rf "$data"
		docker rm -f "$pg" >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

STASHYARD_LISTEN=$addr STASHYARD_PUBLIC_URL=$url STASHYARD_DATABASE_URL=$db \
	STASHYARD_STORAGE_TYPE=filesystem STASHYARD_STORAGE_PATH=$data/blobs STASHYARD_NODE_ID=perf-portal \
	STASHYARD_ADMIN_USERNAME=$admin STASHYARD_ADMIN_PASSWORD=$password \
	"$bin" serve >"$log" 2>&1 &
node=$!
for _ in $(seq 60); do
	if curl -fsS "$url/readyz" >/dev/null 2>&1; then
		break
	fi
	if ! kill -0 "$node" 2>/dev/null; then
		echo "the node exited:" >&2
		cat "$log" >&2
		exit 1
	fi
	sleep 1
done
curl -fsS "$url/readyz" >/dev/null

for repo in perf-big:generic perf-mvn:maven; do
	curl -fsS -u "$admin:$password" -H 'Content-Type: application/json' \
		-d "{\"name\":\"${repo%%:*}\",\"format\":\"${repo#*:}\",\"kind\":\"local\"}" \
		"$url/api/v1/repositories" >/dev/null
done
psql() { docker exec -i "$pg" psql -U stashyard -h 127.0.0.1 -v ON_ERROR_STOP=1 -Atq "$@"; }
generic=$(psql -c "SELECT id FROM repositories WHERE name = 'perf-big'")
maven=$(psql -c "SELECT id FROM repositories WHERE name = 'perf-mvn'")
start=$(date +%s)
psql -1 -v generic="$generic" -v maven="$maven" -v files="$files" -v maven_files=10000 <test/perf/seed.sql
# As TestPerfServerPaths does: vacuumed, analyzed and checkpointed, so autovacuum and a checkpoint do not run
# during the measurements.
for table in blobs artifacts artifact_properties; do
	psql -c "VACUUM (ANALYZE) $table"
done
psql -c CHECKPOINT
echo "seeded $files files in perf-big in $(($(date +%s) - start))s"

export STASHYARD_PERF_URL=$url STASHYARD_PERF_USER=$admin STASHYARD_PERF_PASSWORD=$password
export PORTAL_PERF_RUNS=${PORTAL_PERF_RUNS:-20} PORTAL_PERF_PROFILE=${PORTAL_PERF_PROFILE:-desktop}
export PORTAL_PERF_OUT=${PORTAL_PERF_OUT:-perf-results/portal.json}
cd web
rm -f "$PORTAL_PERF_OUT" # each page adds its results to it
status=0
${PLAYWRIGHT:-npx playwright} test -c playwright.perf.config.ts || status=$?
if [ "$status" != 0 ]; then
	echo "node log (last 50 lines):" >&2
	tail -n 50 "$log" >&2
fi
exit "$status"
