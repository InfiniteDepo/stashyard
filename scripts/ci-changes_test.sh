#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tests scripts/ci-changes.sh: which changes are documentation only, and which touch code the live upstream tests
# exercise.
# Usage: scripts/ci-changes_test.sh
set -euo pipefail

changes=$(cd "$(dirname "$0")" && pwd)/ci-changes.sh
fail=0

# expect code remote paths...: the outputs for a change of these paths.
expect() {
	local want="code=$1 remote=$2" got
	shift 2
	got=$(printf '%s\n' "$@" | "$changes" | tr '\n' ' ' | sed 's/ $//')
	if [ "$got" != "$want" ]; then
		echo "FAIL: [$*]: $got, want $want" >&2
		fail=1
	fi
}

expect false false docs/index.md
expect false false docs/adr/0021-git-server.md README.md mkdocs.yml docs/llms.txt docs/llms-full.txt
expect false false CONTRIBUTING.md test/live/README.md
expect false false docs/assets/logo.svg
expect true false docs/cli.md
expect true false docs/observability.md
expect true false docs/index.md internal/app/app.go
expect true false web/src/main.ts
expect true false .github/workflows/nightly.yml
expect true false internal/formats/npm/npm_test.go
expect true true internal/remote/remote.go
expect true true internal/formats/maven/remote.go
expect true true internal/formats/npm/packument.go
expect true true internal/artifactory/storage.go
expect true true internal/vuln/osv.go
expect true true test/live/proxy/main.go
expect true true .github/workflows/ci.yml
expect true true go.sum
expect true true Dockerfile deploy/compose/docker-compose.yml
expect false false

if [ "$fail" -ne 0 ]; then
	exit 1
fi
echo "ci-changes: ok"
