#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client npm tests against the compose stack (make compose-up): the npm CLI publishing through a virtual
# repository, installing a published package and one from the upstream through the remote, dist-tags,
# deprecation, audit, unpublish, and the refusal of a known malicious package. The upstream is a seeded local
# repository, or npmjs with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/npm.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
NODE=node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"npm-local","format":"npm","kind":"local"}'
REMOTE=$(remote_of npm npm-upstream https://registry.npmjs.org)
repo "{\"name\":\"npm-remote\",\"format\":\"npm\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"npm","format":"npm","kind":"virtual","virtual":{"members":["npm-local","npm-remote"],"defaultDeploy":"npm-local"}}'

# On the host network, so tarball links (on the public URL) are reachable as they are for a developer.
docker run --rm --network host -e TOKEN="$TOKEN" -e REG="$API/npm/npm/" -e UPSTREAM="$UPSTREAM" -e UP="$API/npm/npm-upstream/" "$NODE" sh -eu -c '
export npm_config_update_notifier=false npm_config_fund=false
printf "registry=%s\n//%s:_authToken=%s\n//%s:_authToken=%s\n" "$REG" "${REG#http*://}" "$TOKEN" "${UP#http*://}" "$TOKEN" > ~/.npmrc
fail() { echo "FAIL: $*" >&2; exit 1; }

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with is-number@7.0.0"
	mkdir -p /tmp/seed && cd /tmp/seed
	echo "{\"name\":\"is-number\",\"version\":\"7.0.0\",\"main\":\"index.js\",\"license\":\"MIT\"}" > package.json
	echo "module.exports = (n) => typeof n === \"number\";" > index.js
	npm publish --registry "$UP" 2>/dev/null || npm view --registry "$UP" is-number@7.0.0 version >/dev/null
fi

echo "== ping and whoami"
npm ping
npm whoami

echo "== publish"
mkdir -p /tmp/hello && cd /tmp/hello
cat > package.json <<EOF
{"name":"@example-org/hello","version":"1.0.0","main":"index.js","license":"Apache-2.0"}
EOF
echo "module.exports = () => \"hello\";" > index.js
npm publish
if npm publish 2>/dev/null; then fail "republishing 1.0.0 was accepted"; fi
sed -i "s/1.0.0/1.1.0/" package.json
npm publish --tag beta
[ "$(npm view @example-org/hello dist-tags.latest)" = 1.0.0 ] || fail "latest moved"
[ "$(npm view @example-org/hello dist-tags.beta)" = 1.1.0 ] || fail "beta tag missing"
npm dist-tag add @example-org/hello@1.1.0 stable
npm dist-tag ls @example-org/hello | grep -q "stable: 1.1.0" || fail "dist-tag add"
npm dist-tag rm @example-org/hello stable

echo "== install from the virtual repository (local package and npmjs through the remote)"
mkdir -p /tmp/app && cd /tmp/app
npm init -y >/dev/null
npm install @example-org/hello@1.0.0 is-number@7.0.0
[ "$(node -e "console.log(require(\"@example-org/hello\")())")" = hello ] || fail "the published package does not work"
node -e "require(\"is-number\")" || fail "the remote package does not work"
grep -q "\"resolved\": \"$REG" package-lock.json || fail "lockfile does not resolve through the registry"
if grep "\"resolved\"" package-lock.json | grep -v "$REG"; then fail "a tarball resolved elsewhere"; fi
rm -rf node_modules ~/.npm/_cacache
npm ci

echo "== audit"
npm audit --audit-level=critical

echo "== deprecate and unpublish"
npm deprecate @example-org/hello@1.0.0 "use 1.1.0"
npm view @example-org/hello@1.0.0 deprecated | grep -q "use 1.1.0" || fail "deprecation missing"
npm unpublish @example-org/hello@1.1.0 --force
if npm view @example-org/hello@1.1.0 version 2>/dev/null | grep -q 1.1.0; then fail "1.1.0 still listed"; fi
npm unpublish @example-org/hello --force
if npm view @example-org/hello 2>/dev/null; then fail "the package is still there"; fi
'

echo "== a known malicious package (an OSV MAL-* report, with no severity) is refused"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
python3 - "$WORK/feed.zip" <<'EOF'
import json, sys, zipfile
rec = {"id": "MAL-2026-99999", "modified": "2026-11-01T00:00:00Z", "summary": "Malicious code in @example-org/evil (npm)",
       "affected": [{"package": {"ecosystem": "npm", "name": "@example-org/evil"},
                     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
       "database_specific": {"malicious-packages-origins": [{"source": "stashyard-client-test"}]}}
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("MAL-2026-99999.json", json.dumps(rec))
EOF
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/feed.zip" \
	"$API/api/v1/vulnerabilities/import?feed=npm")
[ "$code" = 200 ] || { echo "FAIL: import the malicious-package report: HTTP $code" >&2; exit 1; }
sleep 2 # every node drops its cached advisories when the import's notification reaches it
docker run --rm --network host -e TOKEN="$TOKEN" -e REG="$API/npm/npm/" "$NODE" sh -eu -c '
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
printf "registry=%s\n//%s:_authToken=%s\n" "$REG" "${REG#http*://}" "$TOKEN" > ~/.npmrc
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p /tmp/evil && cd /tmp/evil
echo "{\"name\":\"@example-org/evil\",\"version\":\"1.0.0\",\"main\":\"index.js\",\"license\":\"MIT\"}" > package.json
echo "module.exports = 1;" > index.js
npm publish 2>/dev/null || npm view @example-org/evil@1.0.0 version >/dev/null
rm -rf ~/.npm/_cacache # npm publish caches the tarball, and an install would take it from there
mkdir -p /tmp/victim && cd /tmp/victim
npm init -y >/dev/null
if npm install @example-org/evil@1.0.0 >/tmp/install.log 2>&1; then cat /tmp/install.log; fail "a malicious package was installed"; fi
grep -q "403" /tmp/install.log || { cat /tmp/install.log; fail "the install did not fail with 403"; }
grep -q "MAL-2026-99999 (known malicious package)" /tmp/install.log || { cat /tmp/install.log; fail "npm does not show the report"; }
[ ! -e node_modules/@example-org/evil ] || fail "the package is in node_modules"
npm unpublish @example-org/evil --force
'
echo "npm client tests passed"
