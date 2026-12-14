#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tests scripts/release-version.sh: calendar version tags are accepted, anything else is refused.
# Usage: scripts/release-version_test.sh
set -euo pipefail

check=$(dirname "$0")/release-version.sh
fail=0
for tag in v2026.12.0 v2026.12.1 v2027.1.0 v2027.1.10 v2026.9.0 v2026.12.0-rc.1 v2026.12.0-rc.0 v2026.12.0-beta.2.x-y; do
	if ! got=$("$check" "$tag" 2>/dev/null); then
		echo "FAIL: $tag refused" >&2
		fail=1
	elif [ "$got" != "${tag#v}" ]; then
		echo "FAIL: $tag printed '$got', want '${tag#v}'" >&2
		fail=1
	fi
done
for tag in "" 2026.12.0 v2026.12 v2026.12.0.1 v2026.012.0 v2026.01.0 v2026.1.00 v2026.1.01 v02026.1.0 v226.1.0 \
	v2026.0.0 v2026.13.0 v26.12.0 v1.2.3 v0.1.0 v2026.12.0- v2026.12.0-rc.01 v2026.12.0+build.1 "v2026.12.0 " V2026.12.0; do
	if "$check" "$tag" >/dev/null 2>&1; then
		echo "FAIL: '$tag' accepted" >&2
		fail=1
	fi
done
if [ "$fail" = 1 ]; then
	exit 1
fi
echo "release versions: ok"
