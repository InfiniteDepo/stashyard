#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The portal's performance budget (docs/performance.md, "Portal"): starts a node with the portal built in on the
# 100,000-file fixture of TestPerfServerPaths (test/perf/seed.sql), then loads its main pages in Playwright's
# Chromium, each cold and many times, and fails when a page's p95 is over its bound (web/perf/budget.json), or,
# with PORTAL_PERF_BASE_BIN, slower than the target branch's measured alongside (web/perf/compare.ts).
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
#                       on a slow 4G network, checked against LCP 2.5 s)
#   PLAYWRIGHT          how to run Playwright from web/ (default "npx playwright"), such as a container with
#                       --network host where Node is not installed
#   PORTAL_PERF_OUT     where the measurements go as JSON (default web/perf-results/portal.json)
#   PORTAL_PERF_BIN     the node's binary (default bin/stashyard), such as another release's to compare with
#   PORTAL_PERF_BASE_BIN
#                       the target branch's binary, to compare with (pull requests and pushes to main in CI): a
#                       second node on its own database in the same PostgreSQL is measured too, its page loads
#                       interleaved with the first's, and the first's p95 times are compared with its
#                       (web/perf/compare.ts)
#   PORTAL_PERF_BASE_DIR
#                       the target branch's checkout: its node is seeded with its own test/perf/seed.sql and
#                       measured with its own web/perf/pages.json, so a change to the schema, a page or a marker
#                       is measured on each side as that side has it (default: this checkout's)
#   PORTAL_PERF_SUMMARY where the Markdown summary goes (default web/perf-results/portal-summary.md)
#   PORTAL_PERF_REPEAT  runs of the whole measurement on the same nodes (default 1; 3 in CI and nightly): each
#                       run but the last records to PORTAL_PERF_OUT and PORTAL_PERF_SUMMARY with -run<N> before
#                       the extension and reports only; the last checks the median of every run's p95, per page
#                       and metric (web/perf/compare.ts): with PORTAL_PERF_BASE_BIN, the change's median against
#                       the target branch's (each run measures both, interleaved), without it against the bounds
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

base_bin=${PORTAL_PERF_BASE_BIN:-}
if [ -n "$base_bin" ] && [ ! -x "$base_bin" ]; then
	echo "PORTAL_PERF_BASE_BIN=$base_bin is not an executable" >&2
	exit 1
fi
repeat=${PORTAL_PERF_REPEAT:-1}
if ! [[ $repeat =~ ^[1-9][0-9]*$ ]]; then
	echo "PORTAL_PERF_REPEAT must be a positive integer, not $repeat" >&2
	exit 1
fi

files=${PORTAL_PERF_FILES:-100000}
admin=perf-admin
password=perf-portal-password # throwaway nodes on the loopback address, removed at the end
pg=${PREFIX:-sy}-perf-pg
dburl() { echo "postgres://stashyard:stashyard@127.0.0.1:55432/$1?sslmode=disable"; }

PERF_PG_TMPFS=1 test/perf/postgres.sh
data=$(mktemp -d "${TMPDIR:-/tmp}/portal-perf.XXXXXX")
nodes=()
cleanup() {
	for node in "${nodes[@]}"; do
		kill "$node" 2>/dev/null || true
		wait "$node" 2>/dev/null || true
	done
	if [ "${KEEP_PERF_DATA:-}" != 1 ]; then
		rm -rf "$data"
		docker rm -f "$pg" >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT
psql() { docker exec -i "$pg" psql -U stashyard -h 127.0.0.1 -v ON_ERROR_STOP=1 -Atq "$@"; }

# start_node <name> <binary> <port> <database> <seed.sql>: a node on its own database and blob directory, seeded
# with the fixture; its log is $data/<name>.log.
start_node() {
	local name=$1 bin=$2 port=$3 database=$4 seed=$5
	local url=http://127.0.0.1:$port log=$data/$name.log
	if [ "$database" != stashyard ]; then
		psql -d stashyard -c "CREATE DATABASE $database"
	fi
	STASHYARD_LISTEN=127.0.0.1:$port STASHYARD_PUBLIC_URL=$url STASHYARD_DATABASE_URL=$(dburl "$database") \
		STASHYARD_STORAGE_TYPE=filesystem STASHYARD_STORAGE_PATH=$data/$name-blobs STASHYARD_NODE_ID=perf-$name \
		STASHYARD_ADMIN_USERNAME=$admin STASHYARD_ADMIN_PASSWORD=$password \
		"$bin" serve >"$log" 2>&1 &
	local node=$!
	nodes+=("$node")
	for _ in $(seq 60); do
		if curl -fsS "$url/readyz" >/dev/null 2>&1; then
			break
		fi
		if ! kill -0 "$node" 2>/dev/null; then
			echo "the $name node exited:" >&2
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
	local generic maven start
	generic=$(psql -d "$database" -c "SELECT id FROM repositories WHERE name = 'perf-big'")
	maven=$(psql -d "$database" -c "SELECT id FROM repositories WHERE name = 'perf-mvn'")
	start=$(date +%s)
	psql -d "$database" -1 -v generic="$generic" -v maven="$maven" -v files="$files" -v maven_files=10000 \
		<"$seed"
	# As TestPerfServerPaths does: vacuumed, analyzed and checkpointed, so autovacuum and a checkpoint do not run
	# during the measurements.
	for table in blobs artifacts artifact_properties; do
		psql -d "$database" -c "VACUUM (ANALYZE) $table"
	done
	psql -d "$database" -c CHECKPOINT
	echo "$name: seeded $files files in perf-big in $(($(date +%s) - start))s"
}

start_node pr "$bin" 18090 stashyard test/perf/seed.sql
url=http://127.0.0.1:18090
base_pages=
if [ -n "$base_bin" ]; then
	base_dir=$(cd "${PORTAL_PERF_BASE_DIR:-.}" && pwd)
	base_seed=$base_dir/test/perf/seed.sql
	[ -f "$base_seed" ] || base_seed=test/perf/seed.sql
	start_node main "$base_bin" 18091 stashyard_base "$base_seed"
	export PORTAL_PERF_BASE_URL=http://127.0.0.1:18091
	# Main's page list, where Playwright (run from web/, perhaps in a container that sees only this checkout)
	# reads it. A main from before pages.json has none: it is measured with this change's.
	if [ -f "$base_dir/web/perf/pages.json" ]; then
		base_pages=$base_dir/web/perf/pages.json
		export PORTAL_PERF_BASE_PAGES=perf-results/main-pages.json
	fi
fi

export STASHYARD_PERF_URL=$url STASHYARD_PERF_USER=$admin STASHYARD_PERF_PASSWORD=$password
export PORTAL_PERF_RUNS=${PORTAL_PERF_RUNS:-20} PORTAL_PERF_PROFILE=${PORTAL_PERF_PROFILE:-desktop}
export PORTAL_PERF_OUT=${PORTAL_PERF_OUT:-perf-results/portal.json}
export PORTAL_PERF_SUMMARY=${PORTAL_PERF_SUMMARY:-perf-results/portal-summary.md}
cd web
if [ -n "$base_pages" ]; then
	mkdir -p perf-results
	cp "$base_pages" perf-results/main-pages.json
fi
# Each run but the last writes its own results and summary (-run<N>) and reports only; the last writes
# PORTAL_PERF_OUT and PORTAL_PERF_SUMMARY and checks the median of every run's p95 (PORTAL_PERF_PREVIOUS lists
# the earlier runs' results).
export PORTAL_PERF_REPEAT=$repeat PORTAL_PERF_PREVIOUS=
final_out=$PORTAL_PERF_OUT final_summary=$PORTAL_PERF_SUMMARY
# The CPU benchmark runs once, in the first run, and every run scales the bounds by its result (perf/portal.perf.ts).
rm -f "$(dirname "$final_out")/cpu.json"
status=0
for round in $(seq "$repeat"); do
	export PORTAL_PERF_ROUND=$round PORTAL_PERF_OUT=$final_out PORTAL_PERF_SUMMARY=$final_summary
	if [ "$round" -lt "$repeat" ]; then
		PORTAL_PERF_OUT=${final_out%.json}-run$round.json PORTAL_PERF_SUMMARY=${final_summary%.md}-run$round.md
	fi
	rm -f "$PORTAL_PERF_OUT" "$PORTAL_PERF_SUMMARY" # each page adds its results to them
	[ "$repeat" = 1 ] || echo "portal performance: run $round of $repeat"
	${PLAYWRIGHT:-npx playwright} test -c playwright.perf.config.ts || status=$?
	PORTAL_PERF_PREVIOUS=${PORTAL_PERF_PREVIOUS:+$PORTAL_PERF_PREVIOUS:}$PORTAL_PERF_OUT
done
if [ "$status" != 0 ]; then
	for log in "$data"/*.log; do
		echo "$(basename "$log") (last 50 lines):" >&2
		tail -n 50 "$log" >&2
	done
fi
exit "$status"
