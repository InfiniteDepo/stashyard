#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks a release tag against the calendar versioning scheme (docs/releasing.md) and prints the version without
# its "v": vYYYY.M.N, the year, the month (1 to 12) and a patch number counting from 0 within the month, with no
# leading zeros, so every version is valid semver and sorts by date (v2026.12.0, v2026.12.1, v2027.1.0). A
# pre-release adds a semver suffix: v2026.12.0-rc.1. .github/workflows/release.yml runs it on every release.
# Terraform provider tags (provider/vX.Y.Z) are not server releases: provider-release.yml checks those.
# Usage: scripts/release-version.sh <tag>
set -euo pipefail

tag=${1:-}
num='(0|[1-9][0-9]*)'
ident='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
re="^v([1-9][0-9]{3})\.([1-9]|1[0-2])\.${num}(-${ident}(\.${ident})*)?$"
if ! [[ "$tag" =~ $re ]]; then
	echo "release tag must be vYYYY.M.N (calendar version, no leading zeros, e.g. v2026.12.0), got '$tag'" >&2
	exit 1
fi
echo "${tag#v}"
