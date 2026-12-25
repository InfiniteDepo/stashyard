#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The real JFrog CLI against the Artifactory-compatible API (ADR 0020, docs/artifactory.md) of the compose stack,
# started with STASHYARD_ARTIFACTORY_ENABLED=true. A pinned jf release is downloaded over https from JFrog's release
# repository into an empty directory of its own and its SHA-256 checked before it runs. It checks jf c add with each
# way of authenticating, then jf rt ping (a key that does not exist must fail it), then jf rt upload (a content PUT,
# and a checksum deploy for a file of 10 KiB or more, with --target-props as matrix parameters), that a read-only
# key cannot upload, that a repository the user may not read answers like one that does not exist, the storage API
# (file and folder info, a listing, and properties read, set and deleted, through jf rt curl), and downloads and
# deletes of what it uploaded, every content checked by SHA-256.
#
# jf rt search, download, delete, set-props and delete-props start with AQL (api/search/aql): it checks each, with
# patterns, --props, --exclude-props, --exclusions, --sort-by and --limit; that a download skips a file it already
# has; that a read-only key cannot delete; and that a repository the user may not read searches like one that does
# not exist.
#
# jf c add with a password (no --basic-auth-only) has jf ask api/security/token for a Stashyard key, which it then
# uses; jf rt copy and jf rt move copy and move files (api/copy, api/move), with their properties, and a read-only
# key, a user without delete, and a target the user may not read change nothing.
#
# jf rt build-publish (api/build) records the build info of an upload and a download with --build-name as a closed
# Stashyard build: the artifact pinned at its sha256, the download as a dependency; publishing the number again fails,
# and the pinned artifact cannot be deleted.
#
# The pins are the sha256 that releases.jfrog.io publishes for each binary, e.g.
#   curl -s https://releases.jfrog.io/artifactory/api/storage/jfrog-cli/v2-jf/<v>/jfrog-cli-linux-amd64/jf
#
#   test/clients/jfrog.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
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
# --access-token (Authorization: Bearer), the key as a basic password, the password itself over basic auth
# (--basic-auth-only), and the password with which jf asks api/security/token for a key on its first run.
# --enc-password=false everywhere a password is given: Stashyard has no encrypted passwords (docs/artifactory.md).
jf c add token --artifactory-url "$URL" --access-token "$KEY" --interactive=false
jf c add basic-key --artifactory-url "$URL" --user admin --password "$KEY" --basic-auth-only --enc-password=false --interactive=false
jf c add basic-password --artifactory-url "$URL" --user admin --password "$ADMIN_PASSWORD" --basic-auth-only --enc-password=false --interactive=false
jf c add password --artifactory-url "$URL" --user admin --password "$ADMIN_PASSWORD" --enc-password=false --interactive=false
jf c add wrong-key --artifactory-url "$URL" --access-token "sy_not-a-key-of-this-server" --interactive=false
echo "== jf c add with an encrypted password fails, naming --enc-password=false"
if jf c add encrypted --artifactory-url "$URL" --user admin --password "$ADMIN_PASSWORD" --interactive=false \
	>"$work/out" 2>&1; then
	cat "$work/out" >&2
	fail "jf c add with an encrypted password succeeded"
fi
grep -q 'enc-password=false' "$work/out" || { cat "$work/out" >&2; fail "jf c add with an encrypted password: no hint"; }
for server in token basic-key basic-password password; do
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
# The first run with password asked api/security/token for a key, which jf now keeps and sends instead of the
# password: a Stashyard key of an hour, with no refresh token (keys are not refreshed).
echo "== jf c add with a password: a key from api/security/token"
conf=$(jf c export password | base64 -d) || fail "jf c export password"
printf '%s' "$conf" | jq -e '(.accessToken | startswith("sy_")) and (.refreshToken // "") == ""' >/dev/null ||
	fail "the password server's configuration has no Stashyard key: $(printf '%s' "$conf" | jq -c '{accessToken: (.accessToken // "" | .[0:3]), refreshToken}')"
MINTED=$(printf '%s' "$conf" | jq -r .accessToken)
key=$(curl -fsS -H "Authorization: Bearer $MINTED" "$API/api/v1/tokens" |
	jq -e '[.tokens[] | select(.name == "artifactory api/security/token")] | max_by(.createdAt)') ||
	fail "the key from api/security/token is not listed"
printf '%s' "$key" | jq -e '(.expiresAt | sub("\\.[0-9]+"; "") | fromdateiso8601) - now | . > 3500 and . <= 3600' \
	>/dev/null || fail "the key from api/security/token does not expire in an hour: $key"
out=$(jf rt ping --server-id password) && [ "$out" = OK ] || fail "ping with the key from api/security/token: $out"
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

# The storage API through jf rt curl, which sends the server's URL and key (jf rt search and set-props need AQL).
# storage <query>: jf rt curl GET of api/storage/$REPO/<query>, into $work/out; it must answer 200.
storage() {
	code=$(jf rt curl --server-id token -s -o "$work/out" -w '%{http_code}' "/api/storage/$REPO/$1")
	[ "$code" = 200 ] || { cat "$work/out" >&2; fail "jf rt curl api/storage/$REPO/$1 answered $code"; }
}
echo "== the storage API: file info, folder info, listings"
storage up/small.bin
jq -e --arg s "$(sha "$work/files/small.bin")" --arg r "$REPO" '.repo == $r and .path == "/up/small.bin" and
	.size == "1024" and .checksums.sha256 == $s and (.checksums.sha1 | test("^[0-9a-f]{40}$")) and
	.originalChecksums == .checksums and (.downloadUri | endswith("/artifactory/" + $r + "/up/small.bin")) and
	(.uri | endswith("/artifactory/api/storage/" + $r + "/up/small.bin"))' "$work/out" >/dev/null ||
	fail "file info: $(cat "$work/out")"
storage up/
jq -e '.path == "/up" and ([.children[] | select(.uri == "/small.bin" and .folder == false)] | length) == 1 and
	([.children[] | select(.uri == "/copy" and .folder == true)] | length) == 1' "$work/out" >/dev/null ||
	fail "folder info: $(cat "$work/out")"
storage 'up/?list&deep=1&listFolders=1&mdTimestamps=1'
jq -e --arg s "$(sha "$work/files/small.bin")" '([.files[].uri] | index("/copy/big.bin") != null and
	index("/copy") != null) and
	([.files[] | select(.uri == "/small.bin")][0] | .size == 1024 and (.sha1 | length) == 40 and .sha2 == $s and
	.mdTimestamps.properties != null and .folder == false) and
	([.files[] | select(.uri == "/copy")][0] | .size == -1 and .folder == true)' "$work/out" >/dev/null ||
	fail "listing: $(cat "$work/out")"
echo "== the storage API: properties"
storage 'up/small.bin?properties=build.name'
jq -e '.properties == {"build.name": ["jf-test"]}' "$work/out" >/dev/null || fail "properties: $(cat "$work/out")"
code=$(jf rt curl --server-id token -s -o "$work/out" -w '%{http_code}' -XPUT "/api/storage/$REPO/up/small.bin?properties=release=yes;stage=qa")
[ "$code" = 204 ] || { cat "$work/out" >&2; fail "PUT properties answered $code"; }
code=$(jf rt curl --server-id token -s -o "$work/out" -w '%{http_code}' -XDELETE "/api/storage/$REPO/up/small.bin?properties=stage")
[ "$code" = 204 ] || { cat "$work/out" >&2; fail "DELETE properties answered $code"; }
storage 'up/small.bin?properties'
jq -e '.properties.release == ["yes"] and .properties.stage == null and .properties.team == ["infra"]' "$work/out" \
	>/dev/null || fail "properties after PUT and DELETE: $(cat "$work/out")"
code=$(jf rt curl --server-id token -s -o "$work/out" -w '%{http_code}' -XPUT "/api/storage/$REPO/up/small.bin?properties=k=a,b")
[ "$code" = 400 ] && jq -e '.errors[0].message | test("multi-valued")' "$work/out" >/dev/null ||
	fail "a multi-valued property answered $code $(cat "$work/out")"
code=$(jf rt curl --server-id token -s -o "$work/out" -w '%{http_code}' -XPUT "/api/storage/$REPO/up/?properties=folder=set")
[ "$code" = 204 ] || { cat "$work/out" >&2; fail "PUT properties on a folder answered $code"; }
storage 'up/copy/big.bin?properties=folder'
jq -e '.properties.folder == ["set"]' "$work/out" >/dev/null || fail "a folder's files: $(cat "$work/out")"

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
code=$(jf rt curl --server-id read-only -s -o "$work/out" -w '%{http_code}' -XPUT "/api/storage/$REPO/up/small.bin?properties=k=v")
[ "$code" = 403 ] || { cat "$work/out" >&2; fail "the read-only key set a property: $code"; }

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
for request in "GET a/b.bin" "GET a/" "GET ?list&deep=1" "GET a/b.bin?properties" "PUT a/b.bin?properties=k=v" \
	"DELETE a/?properties=k"; do
	method=${request%% *} query=${request#* }
	hidden=$(curl -s -o "$work/hidden" -w '%{http_code}' -X "$method" -H "Authorization: Bearer $USER_KEY" \
		"$API/artifactory/api/storage/$HIDDEN/$query")
	missing=$(curl -s -o "$work/missing" -w '%{http_code}' -X "$method" -H "Authorization: Bearer $USER_KEY" \
		"$API/artifactory/api/storage/jf-no-such-repo/$query")
	[ "$hidden" = 404 ] && [ "$missing" = 404 ] && cmp -s "$work/hidden" "$work/missing" ||
		fail "storage $request of a hidden repository answered $hidden $(cat "$work/hidden"); a missing one $missing $(cat "$work/missing")"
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

# AQL, through the commands that start with it. paths <file>: the sorted paths jf rt search reported in <file>.
paths() { jq -r '[.[].path] | sort | join(" ")' "$1"; }
# search <want> <args...>: jf rt search as token must report exactly the paths want (sorted, space-separated).
search() {
	want=$1
	shift
	jf rt search "$@" --server-id token >"$work/out" || { cat "$work/out" >&2; fail "jf rt search $*"; }
	got=$(paths "$work/out")
	[ "$got" = "$want" ] || fail "jf rt search $* found '$got', want '$want'"
}
echo "== jf rt search"
search "$REPO/up/big.bin $REPO/up/copy/big.bin $REPO/up/curl/big.bin $REPO/up/small.bin" "$REPO/up/"
search "$REPO/up/big.bin $REPO/up/small.bin" "$REPO/up/*.bin" --recursive=false
search "$REPO/up/big.bin $REPO/up/copy/big.bin" "$REPO/up/*big.bin" --props "build.name=jf-test"
search "$REPO/up/curl/big.bin" "$REPO/up/" --exclude-props "team=infra"
search "$REPO/up/big.bin $REPO/up/curl/big.bin $REPO/up/small.bin" "$REPO/up/" --exclusions "$REPO/up/copy/*"
search "$REPO/up/small.bin" "$REPO/up/*" --sort-by name --sort-order desc --limit 1
search "" "$REPO/no/such/folder/"
jf rt search "$REPO/up/small.bin" --server-id token >"$work/out" || fail "jf rt search up/small.bin"
jq -e --arg s "$(sha "$work/files/small.bin")" '.[0] | .type == "file" and .size == 1024 and .sha256 == $s and
	(.sha1 | test("^[0-9a-f]{40}$")) and (.md5 | test("^[0-9a-f]{32}$")) and .props.team == ["infra"]' "$work/out" \
	>/dev/null || fail "jf rt search up/small.bin reported $(cat "$work/out")"

echo "== jf rt set-props and delete-props"
jf rt set-props "$REPO/up/*.bin" "stage=prod" --recursive=false --server-id token >"$work/out" ||
	{ cat "$work/out" >&2; fail "jf rt set-props"; }
search "$REPO/up/big.bin $REPO/up/small.bin" "$REPO/up/" --props "stage=prod"
jf rt delete-props "$REPO/up/small.bin" "stage" --server-id token >"$work/out" ||
	{ cat "$work/out" >&2; fail "jf rt delete-props"; }
search "$REPO/up/big.bin" "$REPO/up/" --props "stage=prod"

echo "== jf rt download"
# download <args...>: jf rt download as token, which must report no failure.
download() {
	jf rt download "$@" --server-id token >"$work/out" || { cat "$work/out" >&2; fail "jf rt download $*"; }
	jq -e '.status == "success" and .totals.failure == 0' "$work/out" >/dev/null ||
		fail "jf rt download $* reported $(cat "$work/out")"
}
mkdir "$work/dl" "$work/flat"
download "$REPO/up/" "$work/dl/"
for f in up/small.bin up/big.bin up/copy/big.bin up/curl/big.bin; do
	[ -f "$work/dl/$f" ] || fail "jf rt download did not write $f"
done
[ "$(sha "$work/dl/up/small.bin")" = "$(sha "$work/files/small.bin")" ] || fail "jf rt download up/small.bin differs"
for f in up/big.bin up/copy/big.bin up/curl/big.bin; do
	[ "$(sha "$work/dl/$f")" = "$(sha "$work/files/big.bin")" ] || fail "jf rt download $f differs"
done
# A file the client already has (same md5 and sha1 as AQL reports) is skipped: it is left as it was.
touch -d @981173106 "$work/dl/up/small.bin"
download "$REPO/up/small.bin" "$work/dl/"
[ "$(stat -c %Y "$work/dl/up/small.bin")" = 981173106 ] ||
	fail "jf rt download fetched up/small.bin again, which the client already had"
download "$REPO/up/curl/*.bin" "$work/flat/" --flat
[ "$(ls "$work/flat")" = big.bin ] && [ "$(sha "$work/flat/big.bin")" = "$(sha "$work/files/big.bin")" ] ||
	fail "jf rt download --flat wrote $(ls "$work/flat")"

echo "== a hidden repository searches like a missing one"
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -u "admin:$ADMIN_PASSWORD" --data-binary @"$work/files/small.bin" \
	"$API/artifactory/$HIDDEN/a/secret.bin")
[ "$code" = 201 ] || fail "deploy to $HIDDEN answered $code"
for target in $HIDDEN jf-no-such-repo; do
	jf rt search "$target/" --server-id user >"$work/$target.search" || fail "jf rt search $target/ as $JF_USER"
	jf rt download "$target/" "$work/dl-$target/" --server-id user >"$work/$target.dl" ||
		fail "jf rt download $target/ as $JF_USER"
	curl -s -o "$work/$target.aql" -H "Authorization: Bearer $USER_KEY" -H 'Content-Type: text/plain' \
		-d 'items.find({"repo":"'"$target"'"})' "$API/artifactory/api/search/aql"
done
[ "$(cat "$work/$HIDDEN.search")" = "[]" ] && cmp -s "$work/$HIDDEN.search" "$work/jf-no-such-repo.search" ||
	fail "jf rt search of $HIDDEN as $JF_USER: $(cat "$work/$HIDDEN.search"); a missing one: $(cat "$work/jf-no-such-repo.search")"
jq -e '.totals.success == 0 and .totals.failure == 0' "$work/$HIDDEN.dl" >/dev/null && [ ! -e "$work/dl-$HIDDEN/a" ] ||
	fail "jf rt download of $HIDDEN as $JF_USER: $(cat "$work/$HIDDEN.dl")"
cmp -s "$work/$HIDDEN.aql" "$work/jf-no-such-repo.aql" ||
	fail "AQL of $HIDDEN: $(cat "$work/$HIDDEN.aql"); a missing one: $(cat "$work/jf-no-such-repo.aql")"
jf rt search "*/a/secret.bin" --server-id user >"$work/out" && [ "$(cat "$work/out")" = "[]" ] ||
	fail "jf rt search of every repository as $JF_USER found $(cat "$work/out")"

echo "== jf rt delete"
# A read-only key deletes nothing.
jf rt delete "$REPO/up/big.bin" --server-id read-only --quiet >"$work/out" 2>&1 || true
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/up/big.bin")
[ "$code" = 200 ] || fail "the read-only key deleted up/big.bin: GET answered $code"
# delete <want> <pattern>: jf rt delete as token must report want files deleted and no failure.
delete() {
	jf rt delete "$2" --server-id token --quiet >"$work/out" || { cat "$work/out" >&2; fail "jf rt delete $2"; }
	jq -e --argjson n "$1" '.status == "success" and .totals.success == $n and .totals.failure == 0' "$work/out" \
		>/dev/null || fail "jf rt delete $2 reported $(cat "$work/out")"
}
delete 1 "$REPO/up/small.bin"
# A folder: every file under it.
delete 3 "$REPO/up/"
for p in up/small.bin up/big.bin up/copy/big.bin up/curl/big.bin; do
	code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/$p")
	[ "$code" = 404 ] || fail "GET $p after the deletes answered $code"
done
search "" "$REPO/up/"
# A folder deleted with a plain request, as scripts do.
code=$(jf rt curl --server-id token -s -o /dev/null -w '%{http_code}' -XDELETE "/$REPO/user/")
[ "$code" = 204 ] || fail "jf rt curl DELETE user/ answered $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/user/small.bin")
[ "$code" = 404 ] || fail "GET user/small.bin after the delete answered $code"
echo "== jf rt copy and jf rt move"
upload "$work/files/small.bin" mv/src/small.bin
upload "$work/files/big.bin" mv/src/deep/big.bin
# transfer <copy|move> <want> <args...>: jf rt copy or move, which must report want files and no failure.
transfer() {
	op=$1 want=$2
	shift 2
	jf rt "$op" "$@" >"$work/out" || { cat "$work/out" >&2; fail "jf rt $op $*"; }
	jq -e --argjson n "$want" '.status == "success" and .totals.success == $n and .totals.failure == 0' "$work/out" \
		>/dev/null || fail "jf rt $op $* reported $(cat "$work/out")"
}
transfer copy 2 "$REPO/mv/src/(*)" "$REPO/mv/dry/{1}" --server-id token --dry-run
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/mv/dry/small.bin")
[ "$code" = 404 ] || fail "jf rt copy --dry-run copied: GET answered $code"
# With the key from api/security/token, as a password configuration does.
transfer copy 2 "$REPO/mv/src/(*)" "$REPO/mv/copied/{1}" --server-id password
check mv/copied/small.bin "$work/files/small.bin"
check mv/copied/deep/big.bin "$work/files/big.bin"
storage 'mv/copied/small.bin?properties'
jq -e '.properties.team == ["infra"]' "$work/out" >/dev/null || fail "the copy's properties: $(cat "$work/out")"
check mv/src/small.bin "$work/files/small.bin"
transfer move 2 "$REPO/mv/copied/(*)" "$REPO/mv/moved/{1}" --server-id token
check mv/moved/deep/big.bin "$work/files/big.bin"
for p in mv/copied/small.bin mv/copied/deep/big.bin; do
	code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/$p")
	[ "$code" = 404 ] || fail "GET $p after jf rt move answered $code"
done
# A read-only key copies nothing, and $JF_USER cannot move (no delete), nor copy to a repository it may not read,
# which answers like one that does not exist.
jf rt copy "$REPO/mv/src/(*)" "$REPO/mv/ro/{1}" --server-id read-only >"$work/out" 2>&1 || true
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/mv/ro/small.bin")
[ "$code" = 404 ] || fail "the read-only key copied: GET answered $code"
jf rt move "$REPO/mv/src/small.bin" "$REPO/mv/user/small.bin" --flat --server-id user >"$work/out" 2>&1 || true
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/mv/src/small.bin")
[ "$code" = 200 ] || fail "$JF_USER moved without delete: GET of the source answered $code"
hidden=$(curl -s -o "$work/hidden" -w '%{http_code}' -X POST -H "Authorization: Bearer $USER_KEY" \
	"$API/artifactory/api/copy/$REPO/mv/src/small.bin?to=/$HIDDEN/small.bin")
missing=$(curl -s -o "$work/missing" -w '%{http_code}' -X POST -H "Authorization: Bearer $USER_KEY" \
	"$API/artifactory/api/copy/$REPO/mv/src/small.bin?to=/jf-no-such-repo/small.bin")
[ "$hidden" = 404 ] && [ "$missing" = 404 ] && cmp -s "$work/hidden" "$work/missing" ||
	fail "copy to a hidden repository answered $hidden $(cat "$work/hidden"); a missing one $missing $(cat "$work/missing")"
delete 4 "$REPO/mv/"

echo "== jf rt build-publish"
BUILD=jf-build NUM=$(date +%s)
head -c 4096 /dev/urandom >"$work/files/build.bin"
jf rt upload "$work/files/build.bin" "$REPO/build/build.bin" --server-id token --flat --build-name "$BUILD" \
	--build-number "$NUM" >"$work/out" || { cat "$work/out" >&2; fail "jf rt upload --build-name"; }
upload "$work/files/small.bin" build/dep.bin
jf rt download "$REPO/build/dep.bin" "$work/bdl/" --flat --server-id token --build-name "$BUILD" \
	--build-number "$NUM" >"$work/out" || { cat "$work/out" >&2; fail "jf rt download --build-name"; }
jf rt build-publish "$BUILD" "$NUM" --server-id token --build-url "https://ci.example.org/runs/$NUM" >"$work/out" 2>&1 ||
	{ cat "$work/out" >&2; fail "jf rt build-publish"; }
build=$(curl -fsS -H "Authorization: Bearer $KEY" "$API/api/v1/builds/$BUILD/$NUM") || fail "GET the published build"
printf '%s' "$build" | jq -e --arg r "$REPO" --arg a "sha256:$(sha "$work/files/build.bin")" \
	--arg d "sha256:$(sha "$work/files/small.bin")" --arg u "https://ci.example.org/runs/$NUM" '.closed and
	.ciUrl == $u and .startedAt != null and
	.artifacts == [{"repository": $r, "path": "build/build.bin", "digest": $a, "size": 4096}] and
	.dependencies == [{"path": "dep.bin", "digest": $d}]' >/dev/null || fail "the published build: $build"
if jf rt build-publish "$BUILD" "$NUM" --server-id token >"$work/out" 2>&1; then
	cat "$work/out" >&2
	fail "jf rt build-publish of a number that exists succeeded"
fi
grep -q '409 Conflict' "$work/out" || { cat "$work/out" >&2; fail "jf rt build-publish again did not answer 409"; }
jf rt delete "$REPO/build/build.bin" --server-id token --quiet >"$work/out" 2>&1 || true
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/artifactory/$REPO/build/build.bin")
[ "$code" = 200 ] || fail "the build's artifact was deleted: GET answered $code"
echo "jfrog: ok"
