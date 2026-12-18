#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tests scripts/ci-changes.sh: which changes are documentation only, which touch code the live upstream tests
# exercise, and which touch portal or API code (the portal's performance budget).
# Usage: scripts/ci-changes_test.sh
set -euo pipefail

changes=$(cd "$(dirname "$0")" && pwd)/ci-changes.sh
fail=0

# expect code remote portal paths...: the outputs for a change of these paths.
expect() {
	local want="code=$1 remote=$2 portal=$3" got
	shift 3
	got=$(printf '%s\n' "$@" | "$changes" | tr '\n' ' ' | sed 's/ $//')
	if [ "$got" != "$want" ]; then
		echo "FAIL: [$*]: $got, want $want" >&2
		fail=1
	fi
}

expect false false false docs/index.md
expect false false false docs/adr/0021-git-server.md README.md mkdocs.yml docs/llms.txt docs/llms-full.txt
expect false false false CONTRIBUTING.md test/live/README.md
expect false false false docs/assets/logo.svg
expect true false false docs/cli.md
expect true false false docs/observability.md
expect true false false docs/index.md internal/app/inbound.go
expect true false true web/src/main.ts
expect true false false .github/workflows/release.yml
expect true false false internal/formats/npm/npm_test.go
expect true true false internal/remote/remote.go
expect true true false internal/formats/maven/remote.go
expect true true false internal/formats/npm/packument.go
expect true true false internal/artifactory/storage.go
expect true true false internal/vuln/osv.go
expect true true false test/live/proxy/main.go
expect true true true .github/workflows/ci.yml
expect true true false go.sum
expect true true false Dockerfile deploy/compose/docker-compose.yml
expect true true false internal/httpx/httpx.go
expect true true false internal/format/format.go
expect true true false internal/app/app.go
expect true false false internal/app/perf_test.go
expect true true false internal/config/config.go
expect true true false scripts/ci-docker-mirror.sh
expect true true false .github/workflows/nightly.yml
# Portal and API code runs the portal's budget; its documentation does not.
expect true false true web/src/pages/Browse.tsx
expect true false true web/perf/budget.json
expect true false true internal/portal/portal.go
expect true false true internal/api/tree.go
expect true false true api/openapi.yaml
expect true false true test/perf/portal.sh
expect true false true test/perf/seed.sql
expect true false true test/perf/postgres.sh
expect true false true internal/artifact/search.go
expect true false true internal/db/migrations/0026_example.sql
expect true false true Makefile
expect true false false internal/repo/repo.go
expect false false false web/README.md
# The provider's docs and README are generated and checked by its job: code.
expect true false false terraform/provider/docs/resources/repository.md
expect true false false terraform/provider/README.md
# Nothing listed: everything runs.
expect true true true
expect true true true ""

# A real diff, with renames: both the old and the new path count (git diff --no-renames).
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
git -C "$repo" init -q
git -C "$repo" -c user.name=t -c user.email=t@t commit -q --allow-empty -m base
mkdir -p "$repo/internal/remote" "$repo/docs"
echo 'package remote' >"$repo/internal/remote/x.go"
git -C "$repo" add -A && git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m add
# expect_diff code remote portal what: the outputs for the last commit of the repository.
expect_diff() {
	local want="code=$1 remote=$2 portal=$3" got
	got=$(cd "$repo" && "$changes" HEAD^1 HEAD | tr '\n' ' ' | sed 's/ $//')
	if [ "$got" != "$want" ]; then
		echo "FAIL: $4: $got, want $want" >&2
		fail=1
	fi
}
git -C "$repo" mv internal/remote/x.go docs/x.md
git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m 'to docs'
expect_diff true true false "internal/remote/x.go renamed to docs/x.md"
git -C "$repo" mv docs/x.md internal/remote/x.go
git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m back
git -C "$repo" mv internal/remote/x.go internal/foo.go
git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m 'to internal'
expect_diff true true false "internal/remote/x.go renamed to internal/foo.go"
# A portal file moved out of the portal's paths still runs its budget: the old path counts.
mkdir -p "$repo/web/src"
echo 'export {}' >"$repo/web/src/page.ts"
git -C "$repo" add -A && git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m 'portal file'
git -C "$repo" mv web/src/page.ts docs/page.md
git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m 'portal file to docs'
expect_diff true false true "web/src/page.ts renamed to docs/page.md"
# A diff that fails (an unknown commit) fails the script, rather than reading as documentation only.
if (cd "$repo" && "$changes" no-such-commit HEAD >/dev/null 2>&1); then
	echo "FAIL: a failed git diff gave outputs" >&2
	fail=1
fi

if [ "$fail" -ne 0 ]; then
	exit 1
fi
echo "ci-changes: ok"
