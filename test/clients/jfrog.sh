#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The real JFrog CLI against the Artifactory-compatible API (ADR 0020, docs/artifactory.md) of the compose stack,
# started with STASHYARD_ARTIFACTORY_ENABLED=true. A pinned jf release is downloaded over https from JFrog's release
# repository into an empty directory of its own and its SHA-256 checked before it runs. This step of the rollout
# checks jf c add with each way of authenticating, then jf rt ping; a key that does not exist must fail the ping.
# Later steps add upload, download, search and props.
#
# The pins are the sha256 that releases.jfrog.io publishes for each binary, e.g.
#   curl -s https://releases.jfrog.io/artifactory/api/storage/jfrog-cli/v2-jf/<v>/jfrog-cli-linux-amd64/jf
#
#   test/clients/jfrog.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
ADMIN_PASSWORD=${STASHYARD_ADMIN_PASSWORD:-local-dev-password}
JF_VERSION=2.137.0
JF_SHA256_amd64=282bb4207f12d6eb81fc223a61d392b12d7445f2cb4d02fe10934c31bba14f89
JF_SHA256_arm64=cc2a84de51ec61c98ec5d2e995cda1a9ba6de0188e5c1be864ffcc593410929b

fail() { echo "FAIL: $*" >&2; exit 1; }
case $(uname -m) in
x86_64 | amd64) arch=amd64 sum=$JF_SHA256_amd64 ;;
aarch64 | arm64) arch=arm64 sum=$JF_SHA256_arm64 ;;
*) fail "unsupported architecture $(uname -m)" ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/home"
curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "$work/bin/jf" \
	"https://releases.jfrog.io/artifactory/jfrog-cli/v2-jf/$JF_VERSION/jfrog-cli-linux-$arch/jf"
echo "$sum  $work/bin/jf" | sha256sum -c --quiet - || fail "jf $JF_VERSION does not match its pinned SHA-256"
chmod 755 "$work/bin/jf"
export JFROG_CLI_HOME_DIR="$work/home" JFROG_CLI_AVOID_NEW_VERSION_WARNING=true CI=true
jf() { "$work/bin/jf" "$@"; }
jf --version

echo "== an API key for the admin"
resp=$(curl -fsS -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' -d '{"name":"jfrog-cli-'"$(date +%s)"'","expiresIn":"1d"}' \
	"$API/api/v1/tokens") || fail "create an API key"
KEY=$(printf '%s' "$resp" | jq -er .secret) || fail "no API key in the response"
case $KEY in sy_*) ;; *) fail "no API key" ;; esac

URL=$API/artifactory/
# --access-token (Authorization: Bearer), the key as a basic password, and the password itself over basic auth
# (--basic-auth-only: otherwise jf asks api/security/token for a token, which comes later). --enc-password=false
# everywhere a password is given: Stashyard has no api/security/encryptedPassword (docs/artifactory.md).
jf c add token --artifactory-url "$URL" --access-token "$KEY" --interactive=false
jf c add basic-key --artifactory-url "$URL" --user admin --password "$KEY" --basic-auth-only --enc-password=false --interactive=false
jf c add basic-password --artifactory-url "$URL" --user admin --password "$ADMIN_PASSWORD" --basic-auth-only --enc-password=false --interactive=false
jf c add wrong-key --artifactory-url "$URL" --access-token "sy_not-a-key-of-this-server" --interactive=false
for server in token basic-key basic-password; do
	echo "== jf rt ping ($server)"
	out=$(jf rt ping --server-id "$server") || fail "ping with $server"
	[ "$out" = OK ] || fail "ping with $server answered $out"
done
echo "== jf rt ping with a wrong key fails"
if jf rt ping --server-id wrong-key >"$work/out" 2>&1; then
	cat "$work/out" >&2
	fail "a wrong key was accepted"
fi
grep -q 401 "$work/out" || { cat "$work/out" >&2; fail "a wrong key did not answer 401"; }
# jf has no switch for the X-JFrog-Art-Api header, which older scripts send; curl stands in for them.
echo "== X-JFrog-Art-Api"
out=$(curl -fsS -H "X-JFrog-Art-Api: $KEY" "$API/artifactory/api/system/ping") || fail "ping with X-JFrog-Art-Api"
[ "$out" = OK ] || fail "ping with X-JFrog-Art-Api answered $out"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "X-JFrog-Art-Api: sy_not-a-key-of-this-server" "$API/artifactory/api/system/ping")
[ "$code" = 401 ] || fail "a wrong X-JFrog-Art-Api answered $code"
echo "jfrog: ok"
