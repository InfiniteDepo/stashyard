#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client pnpm tests against the compose stack (make compose-up): pnpm publishing through a virtual npm
# repository, installing the published package and one from the upstream through the remote, a frozen-lockfile
# install from a clean store, and pnpm view. The upstream is a seeded local repository, or npmjs with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh). pnpm itself comes from corepack.
#
#   test/clients/pnpm.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
NODE=node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
PNPM=pnpm@10.34.10

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"pnpm-local","format":"npm","kind":"local"}'
REMOTE=$(remote_of npm pnpm-upstream https://registry.npmjs.org)
repo "{\"name\":\"pnpm-remote\",\"format\":\"npm\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"pnpm","format":"npm","kind":"virtual","virtual":{"members":["pnpm-local","pnpm-remote"],"defaultDeploy":"pnpm-local"}}'

# On the host network, so tarball links (on the public URL) are reachable as they are for a developer.
docker run --rm --network host -e TOKEN="$TOKEN" -e REG="$API/npm/pnpm/" -e UP="$API/npm/pnpm-upstream/" \
	-e UPSTREAM="$UPSTREAM" -e PNPM="$PNPM" -e VERSION="1.0.$(date +%s)" "$NODE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export npm_config_update_notifier=false npm_config_fund=false COREPACK_ENABLE_DOWNLOAD_PROMPT=0
printf "registry=%s\n//%s:_authToken=%s\n//%s:_authToken=%s\n" "$REG" "${REG#http*://}" "$TOKEN" "${UP#http*://}" "$TOKEN" > ~/.npmrc
corepack enable pnpm
corepack prepare "$PNPM" --activate >/dev/null
pnpm --version

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with is-number@7.0.0"
	mkdir -p /tmp/seed && cd /tmp/seed
	echo "{\"name\":\"is-number\",\"version\":\"7.0.0\",\"main\":\"index.js\",\"license\":\"MIT\"}" > package.json
	echo "module.exports = (n) => typeof n === \"number\";" > index.js
	npm publish --registry "$UP" 2>/dev/null || npm view --registry "$UP" is-number@7.0.0 version >/dev/null
fi

echo "== pnpm publish"
mkdir -p /tmp/hello && cd /tmp/hello
echo "{\"name\":\"@example-org/hello-pnpm\",\"version\":\"$VERSION\",\"main\":\"index.js\",\"license\":\"Apache-2.0\",\"dependencies\":{\"is-number\":\"7.0.0\"}}" > package.json
echo "module.exports = () => \"hello \" + require(\"is-number\")(1);" > index.js
pnpm publish --no-git-checks
if pnpm publish --no-git-checks 2>/dev/null; then fail "republishing $VERSION was accepted"; fi
[ "$(pnpm view @example-org/hello-pnpm@$VERSION version)" = "$VERSION" ] || fail "pnpm view"

echo "== pnpm add through the virtual repository (local package, its dependency through the remote)"
mkdir -p /tmp/app && cd /tmp/app
echo "{\"name\":\"app\",\"version\":\"1.0.0\",\"private\":true}" > package.json
pnpm add "@example-org/hello-pnpm@$VERSION"
[ "$(node -e "console.log(require(\"@example-org/hello-pnpm\")())")" = "hello true" ] || fail "the published package does not work"
grep -q "is-number@7.0.0" pnpm-lock.yaml || fail "the lockfile lacks is-number"

echo "== pnpm install --frozen-lockfile from a clean store"
rm -rf node_modules "$(pnpm store path)"
pnpm install --frozen-lockfile
node -e "require(\"@example-org/hello-pnpm\")" || fail "the frozen install does not work"
'
echo "pnpm client tests passed"
