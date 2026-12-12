#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Runs every Go fuzz target for FUZZTIME each (default 10s): short on pull requests, long nightly
# (requirements §13, layer 10). A failing input is saved under the package's testdata/fuzz directory; commit it
# with the fix so it stays a regression test.
#
#   FUZZTIME=5m scripts/fuzz.sh
set -eu
FUZZTIME=${FUZZTIME:-10s}
GO=${GO:-go}
status=0
for file in $(grep -rl --include='*_test.go' '^func Fuzz' internal cmd 2>/dev/null | sort); do
	pkg=./$(dirname "$file")
	for target in $(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$file"); do
		echo "== $pkg $target ($FUZZTIME)"
		$GO test -run '^$' -fuzz "^$target\$" -fuzztime "$FUZZTIME" "$pkg" || status=1
	done
done
exit $status
