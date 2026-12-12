#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Coverage gate (requirements §13, layer 2: at least 80% for core packages). Reads a Go coverage profile written
# with -coverpkg (so a package counts the statements every test binary covers), prints each package's statement
# coverage, and fails if the total or any core package is below the minimum. Usage:
#
#   scripts/coverage-gate.sh coverage.out [MIN]      # MIN defaults to 80
set -euo pipefail

profile=${1:?usage: $0 coverage.out [MIN]}
min=${2:-80}

# The core packages: the API, storage and blobs, data, identity and sign-in, the job queue, the gate, cleanup and
# the format framework. Format implementations, the storage drivers (whose remaining paths are backend failures,
# covered by the conformance suite against each backend) and tooling count toward the total only.
core=(
	internal/api
	internal/artifact
	internal/audit
	internal/auth
	internal/blob
	internal/cleanup
	internal/config
	internal/db
	internal/format
	internal/iam
	internal/jobs
	internal/remote
	internal/repo
	internal/server
	internal/sso
	internal/storage
	internal/vuln
)

module=$(go list -m)
report=$(awk -v module="$module/" '
	NR == 1 { next }   # mode: line
	{
		split($1, loc, ":")
		file = loc[1]
		sub("^" module, "", file)
		key = $1
		stmts[key] = $2
		if ($3 > 0) covered[key] = 1
		pkg = file
		sub("/[^/]*$", "", pkg)
		pkgof[key] = pkg
	}
	END {
		for (k in stmts) {
			total[pkgof[k]] += stmts[k]
			if (k in covered) hit[pkgof[k]] += stmts[k]
			all += stmts[k]
			if (k in covered) allhit += stmts[k]
		}
		for (p in total) printf "%s %.1f\n", p, (total[p] ? 100 * hit[p] / total[p] : 100)
		printf "total %.1f\n", (all ? 100 * allhit / all : 100)
	}' "$profile" | sort)

echo "$report"
fail=0
total=$(awk '$1 == "total" { print $2 }' <<<"$report")
if awk -v t="$total" -v m="$min" 'BEGIN { exit (t >= m) ? 1 : 0 }'; then
	echo "::error::total coverage ${total}% is below ${min}%"
	fail=1
fi
for p in "${core[@]}"; do
	c=$(awk -v p="$p" '$1 == p { print $2 }' <<<"$report")
	if [ -z "$c" ]; then
		echo "::error::core package $p is not in the coverage profile"
		fail=1
	elif awk -v c="$c" -v m="$min" 'BEGIN { exit (c >= m) ? 1 : 0 }'; then
		echo "::error::core package $p has ${c}% coverage, below ${min}%"
		fail=1
	fi
done
[ "$fail" -eq 0 ] && echo "coverage: total ${total}%, every core package at least ${min}%"
exit "$fail"
