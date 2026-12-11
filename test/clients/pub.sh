#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Pub tests against the compose stack (make compose-up): a package published with dart pub publish
# through a virtual repository (twice: the same archive again succeeds), an app resolving it together with path from
# pub.dev through the virtual repository (dart pub get, then dart run), path through the remote alone, and a delete.
#
#   test/clients/pub.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
DART=dart:3.14

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"pub-local","format":"pub","kind":"local"}'
repo '{"name":"pub-remote","format":"pub","kind":"remote","remote":{"url":"https://pub.dev"}}'
repo '{"name":"pubs","format":"pub","kind":"virtual","virtual":{"members":["pub-local","pub-remote"],"defaultDeploy":"pub-local"}}'

VERSION=1.0.$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" "$DART" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export PUB_CACHE=/tmp/pub-cache
# dart pub sends the API key as a bearer token to every URL under the hosted URL it was added for.
echo "$TOKEN" | dart pub token add "$API/pub/pubs" >/dev/null
echo "$TOKEN" | dart pub token add "$API/pub/pub-remote" >/dev/null

echo "== dart pub publish"
mkdir -p /tmp/stash_hello/lib && cd /tmp/stash_hello
cat > pubspec.yaml <<EOF
name: stash_hello
version: $VERSION
description: A package published to Stashyard by the Pub client tests, to check publishing and resolving.
repository: https://registry.example.org/stash_hello
publish_to: $API/pub/pubs
environment:
  sdk: ^3.0.0
EOF
echo "const hello = \"hello from stashyard\";" > lib/stash_hello.dart
echo "# stash_hello" > README.md
echo "## $VERSION" > CHANGELOG.md
echo "Apache-2.0" > LICENSE
dart pub publish --force >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; fail "dart pub publish"; }
grep -q "Successfully uploaded" /tmp/publish.log || { cat /tmp/publish.log; fail "no success message"; }
dart pub publish --force >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; fail "dart pub publish again"; }

echo "== dart pub get through the virtual repository"
mkdir -p /tmp/app/bin && cd /tmp/app
cat > pubspec.yaml <<EOF
name: app
publish_to: none
environment:
  sdk: ^3.0.0
dependencies:
  stash_hello: $VERSION
  path: 1.9.1
EOF
cat > bin/main.dart <<EOF
import "package:path/path.dart" as p;
import "package:stash_hello/stash_hello.dart";
void main() => print(p.join(hello, "ok"));
EOF
export PUB_HOSTED_URL="$API/pub/pubs"
dart pub get >/tmp/get.log 2>&1 || { cat /tmp/get.log; fail "dart pub get"; }
out=$(dart run bin/main.dart 2>&1) || { echo "$out"; fail "dart run"; }
[ "$out" = "hello from stashyard/ok" ] || fail "dart run printed: $out"

echo "== dart pub get through the remote alone"
rm -rf /tmp/pub-cache/hosted /tmp/remote && mkdir -p /tmp/remote && cd /tmp/remote
cat > pubspec.yaml <<EOF
name: remote_app
publish_to: none
environment:
  sdk: ^3.0.0
dependencies:
  path: 1.9.1
EOF
PUB_HOSTED_URL="$API/pub/pub-remote" dart pub get >/tmp/get.log 2>&1 || { cat /tmp/get.log; fail "dart pub get from the remote"; }
[ -f /tmp/pub-cache/hosted/*/path-1.9.1/lib/path.dart ] || { ls -R /tmp/pub-cache | head -20; fail "path not in the pub cache"; }
'

echo "== delete"
url="$API/pub/pubs/packages/stash_hello/versions/$VERSION.tar.gz"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$url")
[ "$code" = 204 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$url")
[ "$code" = 404 ] || { echo "FAIL: deleted archive still served: HTTP $code" >&2; exit 1; }
echo OK
