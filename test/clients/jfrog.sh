#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The real JFrog CLI against the Artifactory-compatible API (ADR 0020, docs/artifactory.md) of the compose stack,
# started with STASHYARD_ARTIFACTORY_ENABLED=true. A pinned jf release is downloaded over https from JFrog's release
# repository into an empty directory of its own and its SHA-256 checked before it runs. It checks jf c add with each
# way of authenticating, then jf rt ping (a key that does not exist must fail it), then jf rt upload (a content PUT,
# and a checksum deploy for a file of 10 KiB or more, with --target-props as matrix parameters), that a read-only
# key cannot upload, that a repository the user may not read answers like one that does not exist, and downloads and
# deletes of what it uploaded, every content checked by SHA-256.
#
# jf rt download and jf rt delete always search with AQL (api/search/aql) first, whatever the flags, which comes in a
# later step of the rollout (docs/artifactory.md); until then downloads and deletes go through jf rt curl, which
# passes plain requests on, and curl.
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

echo "== a generic repository"
REPO=jf-files
code=$(curl -s -o "$work/out" -w '%{http_code}' -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' \
	-d '{"name":"'$REPO'","format":"generic","kind":"local","local":{"allowOverwrite":true}}' "$API/api/v1/repositories")
case $code in 201 | 409) ;; *) cat "$work/out" >&2; fail "create $REPO answered $code" ;; esac

mkdir "$work/files" "$work/got"
head -c 1024 /dev/urandom >"$work/files/small.bin"
head -c 65536 /dev/urandom >"$work/files/big.bin"
sha() { sha256sum "$1" | cut -d' ' -f1; }
# upload <file> <target>: jf rt upload of one file, which must report one success and no failure.
upload() {
	jf rt upload "$1" "$REPO/$2" --server-id token --flat --target-props "build.name=jf-test;team=infra" >"$work/out" ||
		{ cat "$work/out" >&2; fail "jf rt upload $2"; }
	jq -e '.status == "success" and .totals.success == 1 and .totals.failure == 0' "$work/out" >/dev/null ||
		{ cat "$work/out" >&2; fail "jf rt upload $2 reported $(cat "$work/out")"; }
}
echo "== jf rt upload (content)"
upload "$work/files/small.bin" up/small.bin
upload "$work/files/big.bin" up/big.bin
echo "== jf rt upload (checksum deploy of content already stored)"
upload "$work/files/big.bin" up/copy/big.bin
# jf sends the content when a checksum deploy fails, so its success above proves nothing about the deploy itself:
# curl checks it, without a body, as jf sends it (X-Checksum holds the SHA-256).
echo "== checksum deploy"
code=$(curl -s -o "$work/out" -w '%{http_code}' -X PUT -H "Authorization: Bearer $KEY" -H "X-Checksum-Deploy: true" \
	-H "X-Checksum: $(sha256sum "$work/files/big.bin" | cut -d' ' -f1)" "$API/artifactory/$REPO/up/curl/big.bin")
[ "$code" = 201 ] || { cat "$work/out" >&2; fail "checksum deploy answered $code"; }
jq -e --arg s "$(sha256sum "$work/files/big.bin" | cut -d' ' -f1)" '.checksums.sha256 == $s and .size == "65536"' \
	"$work/out" >/dev/null || fail "checksum deploy answered $(cat "$work/out")"

# check <path> <file>: the stored file at path has the SHA-256 of file, by curl (with its X-Checksum-Sha256) and
# by jf rt curl.
check() {
	hdr=$(curl -fsS -D - -o "$work/got/curl" -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/$1") ||
		fail "curl GET $1"
	[ "$(sha "$work/got/curl")" = "$(sha "$2")" ] || fail "curl GET $1: the content differs"
	printf '%s' "$hdr" | tr -d '\r' | grep -qix "x-checksum-sha256: $(sha "$2")" || fail "GET $1: X-Checksum-Sha256 in $hdr"
	printf '%s' "$hdr" | tr -d '\r' | grep -qi "^x-checksum-sha1: [0-9a-f]\{40\}$" || fail "GET $1: no X-Checksum-Sha1 in $hdr"
	jf rt curl --server-id token -sS -f -o "$work/got/jf" "/$REPO/$1" || fail "jf rt curl GET $1"
	[ "$(sha "$work/got/jf")" = "$(sha "$2")" ] || fail "jf rt curl GET $1: the content differs"
}
echo "== downloads"
check up/small.bin "$work/files/small.bin"
check up/big.bin "$work/files/big.bin"
check up/copy/big.bin "$work/files/big.bin"
check up/curl/big.bin "$work/files/big.bin"
echo "== the properties of --target-props"
props=$(curl -fsS -H "Authorization: Bearer $KEY" "$API/api/v1/repositories/$REPO/artifact?path=up/small.bin") ||
	fail "artifact details"
printf '%s' "$props" | jq -e '.properties["build.name"] == "jf-test" and .properties.team == "infra"' >/dev/null ||
	fail "properties of up/small.bin: $props"

echo "== a read-only key cannot jf rt upload"
resp=$(curl -fsS -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' \
	-d '{"name":"jfrog-cli-ro-'"$(date +%s)"'","expiresIn":"1d","readOnly":true}' "$API/api/v1/tokens") ||
	fail "create a read-only API key"
RO_KEY=$(printf '%s' "$resp" | jq -er .secret) || fail "no read-only API key in the response"
jf c add read-only --artifactory-url "$URL" --access-token "$RO_KEY" --interactive=false
if jf rt upload "$work/files/small.bin" "$REPO/ro/small.bin" --server-id read-only --flat >"$work/out" 2>&1 &&
	jq -e '.totals.failure == 0' "$work/out" >/dev/null 2>&1; then
	cat "$work/out" >&2
	fail "a read-only key uploaded"
fi
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/ro/small.bin")
[ "$code" = 404 ] || fail "the read-only key's upload is there: GET answered $code"
out=$(jf rt ping --server-id read-only) && [ "$out" = OK ] || fail "ping with the read-only key answered $out"

# A user who may use $REPO only: a repository they may not read answers exactly like one that does not exist, to
# curl and to jf rt upload.
echo "== a hidden repository answers like a missing one"
HIDDEN=jf-hidden
code=$(curl -s -o "$work/out" -w '%{http_code}' -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' \
	-d '{"name":"'$HIDDEN'","format":"generic","kind":"local"}' "$API/api/v1/repositories")
case $code in 201 | 409) ;; *) cat "$work/out" >&2; fail "create $HIDDEN answered $code" ;; esac
JF_USER=jf-user
JF_PASSWORD=jf-user-password-1
code=$(curl -s -o "$work/out" -w '%{http_code}' -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' \
	-d '{"username":"'$JF_USER'","password":"'$JF_PASSWORD'"}' "$API/api/v1/users")
case $code in 201 | 409) ;; *) cat "$work/out" >&2; fail "create user $JF_USER answered $code" ;; esac
target='{"name":"jf-user","repositories":["'$REPO'"],"grants":[{"user":"'$JF_USER'","actions":["read","deploy"]}]}'
code=$(curl -s -o "$work/out" -w '%{http_code}' -X PUT -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' \
	-d "$target" "$API/api/v1/permissions/jf-user")
case $code in 200 | 201) ;; *)
	code=$(curl -s -o "$work/out" -w '%{http_code}' -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' \
		-d "$target" "$API/api/v1/permissions")
	[ "$code" = 201 ] || { cat "$work/out" >&2; fail "grant $JF_USER answered $code"; }
	;;
esac
resp=$(curl -fsS -u "$JF_USER:$JF_PASSWORD" -H 'Content-Type: application/json' \
	-d '{"name":"jfrog-cli-'"$(date +%s)"'","expiresIn":"1d"}' "$API/api/v1/tokens") || fail "create $JF_USER's API key"
USER_KEY=$(printf '%s' "$resp" | jq -er .secret) || fail "no API key for $JF_USER in the response"
for method in GET PUT DELETE; do
	hidden=$(curl -s -o "$work/hidden" -w '%{http_code}' -X "$method" --data-binary @"$work/files/small.bin" \
		-H "Authorization: Bearer $USER_KEY" "$API/artifactory/$HIDDEN/a/b.bin")
	missing=$(curl -s -o "$work/missing" -w '%{http_code}' -X "$method" --data-binary @"$work/files/small.bin" \
		-H "Authorization: Bearer $USER_KEY" "$API/artifactory/jf-no-such-repo/a/b.bin")
	[ "$hidden" = 404 ] && [ "$missing" = 404 ] && cmp -s "$work/hidden" "$work/missing" ||
		fail "$method of a hidden repository answered $hidden $(cat "$work/hidden"); a missing one $missing $(cat "$work/missing")"
done
jf c add user --artifactory-url "$URL" --access-token "$USER_KEY" --interactive=false
for target in $HIDDEN jf-no-such-repo; do
	if jf rt upload "$work/files/small.bin" "$target/a/small.bin" --server-id user --flat >"$work/$target.out" 2>&1 &&
		jq -e '.totals.failure == 0' "$work/$target.out" >/dev/null 2>&1; then
		cat "$work/$target.out" >&2
		fail "jf rt upload to $target succeeded"
	fi
done
code=$(curl -s -o /dev/null -w '%{http_code}' -u "admin:$ADMIN_PASSWORD" "$API/artifactory/$HIDDEN/a/small.bin")
[ "$code" = 404 ] || fail "the upload to $HIDDEN is there: GET answered $code"
upload_as_user=$(jf rt upload "$work/files/small.bin" "$REPO/user/small.bin" --server-id user --flat) ||
	fail "jf rt upload as $JF_USER to $REPO: $upload_as_user"

echo "== deletes"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/up/small.bin")
[ "$code" = 204 ] || fail "DELETE up/small.bin answered $code"
# A folder: every file under it.
code=$(jf rt curl --server-id token -s -o /dev/null -w '%{http_code}' -XDELETE "/$REPO/up/")
[ "$code" = 204 ] || fail "jf rt curl DELETE up/ answered $code"
for p in up/small.bin up/big.bin up/copy/big.bin up/curl/big.bin; do
	code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/$p")
	[ "$code" = 404 ] || fail "GET $p after the deletes answered $code"
done
echo "jfrog: ok"
