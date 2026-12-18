#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The nightly real-disk upload timings (nightly.yml, perf-disk; docs/performance.md, "Uploads on a real disk"):
#
#   test/perf/disk-report.sh RESULTS HISTORY >> "$GITHUB_STEP_SUMMARY"
#
# RESULTS is the STASHYARD_PERF_TRACK file of this run: one JSON line per check (TestPerfServerPaths/uploads).
# HISTORY is the JSON-lines history carried from run to run; this run's line is appended to it (it is created if
# missing, and keeps the last 400 runs). Prints Markdown: this run's percentiles, the p99 trend over the last 14
# runs, and the node's phases (Server-Timing) for the five slowest samples of each check.
set -eu
results=$1
history=$2
mkdir -p "$(dirname "$history")"
touch "$history"

echo "## Upload timings on a real disk (tracked, not gated)"
echo
if [ ! -s "$results" ]; then
	echo "No results: the upload test did not get as far as timing a check (see the job's log)."
	exit 0
fi

line=$(jq -cs --arg date "$(date -u +%Y-%m-%d)" --arg commit "${GITHUB_SHA:-unknown}" --arg run "${GITHUB_RUN_ID:-}" \
	'{date: $date, commit: $commit[0:12], run: $run,
	  checks: map({check, n, p50_ms, p95_ms, p99_ms, max_ms})}' "$results")
tmp=$(mktemp)
{ cat "$history"; echo "$line"; } | tail -n 400 > "$tmp"
mv "$tmp" "$history"

echo "Milliseconds, client side. The bound (the Performance smoke's, on a RAM disk) is shown for scale only."
echo
echo "| Check | n | p50 | p95 | p99 | max | bound |"
echo "|---|---|---|---|---|---|---|"
jq -r '"| \(.check) | \(.n) | \(.p50_ms) | \(.p95_ms) | \(.p99_ms) | \(.max_ms) | \(.bound_ms) |"' "$results"
echo

echo "### p99 over the last 14 runs"
echo
jq -rs '
	.[-14:] as $runs
	| (reduce ($runs[].checks[].check) as $c ([]; if index([$c]) then . else . + [$c] end)) as $names
	| "| Date | Commit | " + ($names | join(" | ")) + " |",
	  "|---|---|" + ($names | map("---|") | join("")),
	  ($runs[] | . as $r
	   | "| \($r.date) | \($r.commit) | "
	     + ($names | map(. as $n | ($r.checks | map(select(.check == $n)) | .[0].p99_ms // "") | tostring) | join(" | "))
	     + " |")' "$history"
echo

echo "### Where the slowest samples spent their time (the node's Server-Timing, ms)"
echo
jq -r '"<details><summary>\(.check): its slowest samples</summary>\n",
	(.slowest[:5][] | "- \(.ms): `\(.timing)`"),
	"\n</details>\n"' "$results"
