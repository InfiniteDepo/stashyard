#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Runs every Go fuzz target for FUZZTIME each (default 10s): short on pull requests, long nightly
# (requirements §13, layer 10). A failing input is saved under the package's testdata/fuzz directory; commit it
# with the fix so it stays a regression test. FUZZ_SHARDS splits the targets into that many shards (in a fixed
# order) and FUZZ_SHARD (0 to FUZZ_SHARDS-1) picks the one to run, for a CI matrix.
#
#   FUZZTIME=5m scripts/fuzz.sh
#   FUZZTIME=3m FUZZ_SHARDS=4 FUZZ_SHARD=0 scripts/fuzz.sh
set -eu
FUZZTIME=${FUZZTIME:-10s}
FUZZ_SHARDS=${FUZZ_SHARDS:-1}
FUZZ_SHARD=${FUZZ_SHARD:-0}
GO=${GO:-go}
status=0
i=0
for file in $(grep -rl --include='*_test.go' '^func Fuzz' internal cmd 2>/dev/null | sort); do
	pkg=./$(dirname "$file")
	for target in $(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$file"); do
		i=$((i + 1))
		[ $(((i - 1) % FUZZ_SHARDS)) -eq "$FUZZ_SHARD" ] || continue
		echo "== $pkg $target ($FUZZTIME)"
		$GO test -run '^$' -fuzz "^$target\$" -fuzztime "$FUZZTIME" "$pkg" || status=1
	done
done
exit $status
