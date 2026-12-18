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
expect true false docs/index.md internal/app/inbound.go
expect true false web/src/main.ts
expect true false .github/workflows/release.yml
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
expect true true internal/httpx/httpx.go
expect true true internal/format/format.go
expect true true internal/app/app.go
expect true false internal/app/perf_test.go
expect true true internal/config/config.go
expect true true scripts/ci-docker-mirror.sh
expect true true .github/workflows/nightly.yml
# The provider's docs and README are generated and checked by its job: code.
expect true false terraform/provider/docs/resources/repository.md
expect true false terraform/provider/README.md
# Nothing listed: everything runs.
expect true true
expect true true ""

# A real diff, with renames: both the old and the new path count (git diff --no-renames).
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
git -C "$repo" init -q
git -C "$repo" -c user.name=t -c user.email=t@t commit -q --allow-empty -m base
mkdir -p "$repo/internal/remote" "$repo/docs"
echo 'package remote' >"$repo/internal/remote/x.go"
git -C "$repo" add -A && git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m add
# expect_diff code remote: the outputs for the last commit of the repository.
expect_diff() {
	local want="code=$1 remote=$2" got
	got=$(cd "$repo" && "$changes" HEAD^1 HEAD | tr '\n' ' ' | sed 's/ $//')
	if [ "$got" != "$want" ]; then
		echo "FAIL: $3: $got, want $want" >&2
		fail=1
	fi
}
git -C "$repo" mv internal/remote/x.go docs/x.md
git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m 'to docs'
expect_diff true true "internal/remote/x.go renamed to docs/x.md"
git -C "$repo" mv docs/x.md internal/remote/x.go
git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m back
git -C "$repo" mv internal/remote/x.go internal/foo.go
git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m 'to internal'
expect_diff true true "internal/remote/x.go renamed to internal/foo.go"
# A diff that fails (an unknown commit) fails the script, rather than reading as documentation only.
if (cd "$repo" && "$changes" no-such-commit HEAD >/dev/null 2>&1); then
	echo "FAIL: a failed git diff gave outputs" >&2
	fail=1
fi

if [ "$fail" -ne 0 ]; then
	exit 1
fi
echo "ci-changes: ok"
