#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The setup-jfrog-cli GitHub Action against the Artifactory-compatible API (ADR 0020, docs/artifactory.md), run by
# the setup-jfrog-cli job of .github/workflows/ci.yml in two steps around the action:
#
#   test/clients/setup-jfrog-cli.sh prepare   before it: an API key, and a generic remote of JFrog's CLI releases
#                                             (https://releases.jfrog.io/artifactory/jfrog-cli) for the action's
#                                             download-repository; writes JF_URL and JF_ACCESS_TOKEN to $GITHUB_ENV
#                                             and the CLI version to $GITHUB_OUTPUT
#   test/clients/setup-jfrog-cli.sh check     after it: the CLI it installed came through that remote and is the
#                                             pinned binary, then jf rt ping, upload, download with a spec, search,
#                                             set-props and delete with the server the action configured; then it
#                                             starts the build info afresh with one upload and one download, which
#                                             the action's post step publishes (jf rt build-publish)
#
# The CLI version and its SHA-256 are test/clients/jfrog.sh's pins: the action downloads jfrog, which JFrog
# publishes as the same binary as jf. The job's post step (jf rt ping, the build-info publish, then the job summary)
# is checked from the job's log by the setup-jfrog-cli-post job.
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
ADMIN_PASSWORD=${STASHYARD_ADMIN_PASSWORD:-local-dev-password}
REMOTE=jfrog-cli-releases
REPO=setup-jfrog-cli
here=$(dirname "$0")
JF_VERSION=$(sed -n 's/^JF_VERSION=//p' "$here/jfrog.sh")

fail() { echo "FAIL: $*" >&2; exit 1; }
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) fail "unsupported architecture $(uname -m)" ;;
esac
SUM=$(sed -n "s/^JF_SHA256_$arch=//p" "$here/jfrog.sh")
[ -n "$JF_VERSION" ] && [ -n "$SUM" ] || fail "no JF_VERSION or JF_SHA256_$arch in $here/jfrog.sh"

# repo <json>: create a repository as the admin (it may exist from an earlier run on the same stack).
repo() {
	code=$(curl -s -o /tmp/setup-jfrog-cli.out -w '%{http_code}' -u "admin:$ADMIN_PASSWORD" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) cat /tmp/setup-jfrog-cli.out >&2; fail "create repository $1 answered $code" ;; esac
}

prepare() {
	: "${GITHUB_ENV:?prepare writes the action's environment to \$GITHUB_ENV}" "${GITHUB_OUTPUT:?}"
	resp=$(curl -fsS -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' \
		-d '{"name":"setup-jfrog-cli-'"$(date +%s)"'","expiresIn":"1d"}' "$API/api/v1/tokens") || fail "create an API key"
	key=$(printf '%s' "$resp" | jq -er .secret) || fail "no API key in the response"
	case $key in sy_*) ;; *) fail "no API key" ;; esac
	echo "::add-mask::$key"
	repo '{"name":"'$REMOTE'","format":"generic","kind":"remote","remote":{"url":"https://releases.jfrog.io/artifactory/jfrog-cli"}}'
	repo '{"name":"'$REPO'","format":"generic","kind":"local","local":{"allowOverwrite":true}}'
	{
		echo "JF_URL=$API"
		echo "JF_ACCESS_TOKEN=$key"
	} >>"$GITHUB_ENV"
	echo "version=$JF_VERSION" >>"$GITHUB_OUTPUT"
	echo "download-repository=$REMOTE" >>"$GITHUB_OUTPUT"
}

check() {
	: "${JF_ACCESS_TOKEN:?check runs after prepare, in the same job}"
	export JFROG_CLI_AVOID_NEW_VERSION_WARNING=true
	echo "== the CLI the action installed"
	bin=$(command -v jf) || fail "jf is not on the PATH"
	echo "$SUM  $bin" | sha256sum -c --quiet - || fail "$bin does not match jf $JF_VERSION's pinned SHA-256"
	jf --version | grep -q " $JF_VERSION\$" || fail "jf --version: $(jf --version), want $JF_VERSION"
	# The action downloads <download-repository>/v2/<version>/jfrog-cli-linux-<arch>/jfrog: through the remote, so
	# it is in the remote's cache, with the same content.
	cached=$(curl -fsS -H "Authorization: Bearer $JF_ACCESS_TOKEN" \
		"$API/artifactory/api/storage/$REMOTE-cache/v2/$JF_VERSION/jfrog-cli-linux-$arch/jfrog") ||
		fail "the CLI is not in $REMOTE's cache: the action did not download it through Stashyard"
	printf '%s' "$cached" | jq -e --arg s "$SUM" '.checksums.sha256 == $s' >/dev/null ||
		fail "the cached CLI differs: $cached"

	echo "== jf rt ping (the server the action configured)"
	[ "$(jf rt ping)" = OK ] || fail "jf rt ping"

	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	mkdir -p "$work/files/a/b" "$work/got"
	head -c 2048 /dev/urandom >"$work/files/a/one.bin"
	head -c 70000 /dev/urandom >"$work/files/a/b/two.bin"
	echo "== jf rt upload"
	(cd "$work/files" && jf rt upload "a/*" "$REPO/ci/" --target-props "team=infra" >"$work/out") ||
		{ cat "$work/out" >&2; fail "jf rt upload"; }
	jq -e '.status == "success" and .totals.success == 2 and .totals.failure == 0' "$work/out" >/dev/null ||
		fail "jf rt upload reported $(cat "$work/out")"

	echo "== jf rt download --spec"
	cat >"$work/spec.json" <<EOF
{"files": [{"pattern": "$REPO/ci/a/*", "target": "$work/got/", "props": "team=infra", "flat": "true"}]}
EOF
	jf rt download --spec "$work/spec.json" >"$work/out" || { cat "$work/out" >&2; fail "jf rt download --spec"; }
	jq -e '.status == "success" and .totals.success == 2 and .totals.failure == 0' "$work/out" >/dev/null ||
		fail "jf rt download reported $(cat "$work/out")"
	cmp "$work/files/a/one.bin" "$work/got/one.bin" || fail "one.bin differs after the download"
	cmp "$work/files/a/b/two.bin" "$work/got/two.bin" || fail "two.bin differs after the download"

	echo "== jf rt search and set-props"
	jf rt set-props "$REPO/ci/a/b/*" "stage=qa" >"$work/out" || { cat "$work/out" >&2; fail "jf rt set-props"; }
	jf rt search "$REPO/ci/" --props "stage=qa" >"$work/out" || { cat "$work/out" >&2; fail "jf rt search"; }
	got=$(jq -r '[.[].path] | sort | join(" ")' "$work/out")
	[ "$got" = "$REPO/ci/a/b/two.bin" ] || fail "jf rt search --props stage=qa found '$got'"

	echo "== jf rt delete"
	jf rt delete "$REPO/ci/" --quiet >"$work/out" || { cat "$work/out" >&2; fail "jf rt delete"; }
	jq -e '.status == "success" and .totals.success == 2' "$work/out" >/dev/null ||
		fail "jf rt delete reported $(cat "$work/out")"
	jf rt search "$REPO/ci/" >"$work/out" || fail "jf rt search after the delete"
	[ "$(jq length "$work/out")" = 0 ] || fail "files left after jf rt delete: $(cat "$work/out")"

	# The action set JFROG_CLI_BUILD_NAME and _NUMBER, so the commands above collected build info for files deleted
	# since. Start it afresh with files that stay, for the post step to publish.
	echo "== build info for the post step"
	jf rt build-clean "$JFROG_CLI_BUILD_NAME" "$JFROG_CLI_BUILD_NUMBER" || fail "jf rt build-clean"
	(cd "$work/files" && jf rt upload "a/one.bin" "$REPO/build/" >"$work/out") || { cat "$work/out" >&2; fail "jf rt upload (build)"; }
	jf rt download "$REPO/build/a/one.bin" "$work/build-got/" --flat >"$work/out" ||
		{ cat "$work/out" >&2; fail "jf rt download (build)"; }
	jf rt build-publish --dry-run >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "jf rt build-publish --dry-run"; }
	grep -q '"originalDeploymentRepo": "'"$REPO"'"' "$work/out" || { cat "$work/out" >&2; fail "no artifact collected"; }
	echo "setup-jfrog-cli: OK"
}

case ${1:-} in
prepare) prepare ;;
check) check ;;
*) fail "usage: $0 prepare|check" ;;
esac
