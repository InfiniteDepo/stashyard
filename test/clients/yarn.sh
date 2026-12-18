#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Yarn (Berry) tests against the compose stack (make compose-up): yarn npm publish through a virtual
# npm repository, yarn add of the published package and one from the upstream through the remote, an immutable
# install from a clean cache, and yarn npm info. The upstream is a seeded local repository, or npmjs with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh). Yarn itself comes from corepack.
#
#   test/clients/yarn.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
NODE=node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
YARN=yarn@4.19.0

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"yarn-local","format":"npm","kind":"local"}'
REMOTE=$(remote_of npm yarn-upstream https://registry.npmjs.org)
repo "{\"name\":\"yarn-remote\",\"format\":\"npm\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"yarn","format":"npm","kind":"virtual","virtual":{"members":["yarn-local","yarn-remote"],"defaultDeploy":"yarn-local"}}'

# On the host network, so tarball links (on the public URL) are reachable as they are for a developer.
docker run --rm --network host -e TOKEN="$TOKEN" -e REG="$API/npm/yarn/" -e UP="$API/npm/yarn-upstream/" \
	-e UPSTREAM="$UPSTREAM" -e YARN="$YARN" -e VERSION="1.0.$(date +%s)" "$NODE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export npm_config_update_notifier=false npm_config_fund=false COREPACK_ENABLE_DOWNLOAD_PROMPT=0
export YARN_ENABLE_TELEMETRY=0 YARN_ENABLE_GLOBAL_CACHE=0 YARN_NODE_LINKER=node-modules
host=${REG#http*://}; host=${host%%/*}
cat > ~/.yarnrc.yml <<RC
npmRegistryServer: "$REG"
npmAlwaysAuth: true
# The test publishes and installs within seconds, inside the default quarantine of Yarn.
npmMinimalAgeGate: 0
npmAuthToken: "$TOKEN"
unsafeHttpWhitelist: ["${host%%:*}"]
RC
corepack enable yarn
corepack prepare "$YARN" --activate >/dev/null

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with is-number@7.0.0"
	printf "//%s:_authToken=%s\n" "${UP#http*://}" "$TOKEN" > ~/.npmrc
	mkdir -p /tmp/seed && cd /tmp/seed
	echo "{\"name\":\"is-number\",\"version\":\"7.0.0\",\"main\":\"index.js\",\"license\":\"MIT\"}" > package.json
	echo "module.exports = (n) => typeof n === \"number\";" > index.js
	npm publish --registry "$UP" 2>/dev/null || npm view --registry "$UP" is-number@7.0.0 version >/dev/null
fi

echo "== yarn npm publish"
mkdir -p /tmp/hello && cd /tmp/hello
echo "{\"name\":\"@example-org/hello-yarn\",\"version\":\"$VERSION\",\"main\":\"index.js\",\"license\":\"Apache-2.0\",\"packageManager\":\"$YARN\",\"dependencies\":{\"is-number\":\"7.0.0\"}}" > package.json
echo "module.exports = () => \"hello \" + require(\"is-number\")(1);" > index.js
touch yarn.lock
yarn --version
yarn install
yarn npm publish
if yarn npm publish >/dev/null 2>&1; then fail "republishing $VERSION was accepted"; fi
yarn npm info "@example-org/hello-yarn@$VERSION" --fields version | grep -q "$VERSION" || fail "yarn npm info"

echo "== yarn add through the virtual repository (local package, its dependency through the remote)"
mkdir -p /tmp/app && cd /tmp/app
echo "{\"name\":\"app\",\"version\":\"1.0.0\",\"private\":true,\"packageManager\":\"$YARN\"}" > package.json
touch yarn.lock
yarn add "@example-org/hello-yarn@$VERSION"
[ "$(node -e "console.log(require(\"@example-org/hello-yarn\")())")" = "hello true" ] || fail "the published package does not work"
grep -q "is-number@npm:7.0.0" yarn.lock || fail "the lockfile lacks is-number"

echo "== yarn install --immutable from a clean cache"
rm -rf node_modules .yarn/cache
yarn install --immutable
node -e "require(\"@example-org/hello-yarn\")" || fail "the immutable install does not work"
'
echo "yarn client tests passed"
