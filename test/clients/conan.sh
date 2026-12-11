#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Conan 2 tests against the compose stack (make compose-up): a header-only recipe created with conan
# create and uploaded through a virtual repository (twice: a forced re-upload of the same revision succeeds), installed
# back from a clean cache, found with conan search and conan list, nlohmann_json from ConanCenter (center2.conan.io)
# installed through the virtual repository and through the remote alone, and a delete with conan remove.
#
#   test/clients/conan.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
PYTHON=python:3.12-slim

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"conan-local","format":"conan","kind":"local"}'
repo '{"name":"conan-remote","format":"conan","kind":"remote","remote":{"url":"https://center2.conan.io"}}'
repo '{"name":"conans","format":"conan","kind":"virtual","virtual":{"members":["conan-local","conan-remote"],"defaultDeploy":"conan-local"}}'

VERSION=1.0.$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" "$PYTHON" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
pip install --quiet --disable-pip-version-check --root-user-action=ignore "conan>=2,<3" >/tmp/pip.log 2>&1 || { cat /tmp/pip.log; fail "install conan"; }
conan profile detect --force >/dev/null 2>&1
conan remote remove conancenter >/dev/null
conan remote add stash "$API/conan/conans"
conan remote add stashremote "$API/conan/conan-remote"
# Conan logs in with these when the server answers 401: the user name and an API key (here the bootstrap token).
export CONAN_LOGIN_USERNAME_STASH=admin CONAN_PASSWORD_STASH="$TOKEN"
export CONAN_LOGIN_USERNAME_STASHREMOTE=admin CONAN_PASSWORD_STASHREMOTE="$TOKEN"

echo "== conan create and upload"
mkdir -p /tmp/hello/include && cd /tmp/hello
echo "#define HELLO \"hello from stashyard\"" > include/hello.h
cat > conanfile.py <<EOF
from conan import ConanFile
from conan.tools.files import copy

class Hello(ConanFile):
    name = "hello"
    version = "$VERSION"
    package_type = "header-library"
    exports_sources = "include/*"
    no_copy_source = True

    def package(self):
        copy(self, "*.h", self.source_folder, self.package_folder)

    def package_id(self):
        self.info.clear()
EOF
conan create . >/tmp/create.log 2>&1 || { cat /tmp/create.log; fail "conan create"; }
conan upload "hello/$VERSION" -r stash -c >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "conan upload"; }
conan upload "hello/$VERSION" -r stash -c --force >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "conan upload again"; }

echo "== install from a clean cache"
conan remove "*" -c >/dev/null
conan install --requires="hello/$VERSION" -r stash --deployer=full_deploy --deployer-folder=/tmp/deploy >/tmp/install.log 2>&1 ||
	{ cat /tmp/install.log; fail "conan install hello"; }
grep -rq "hello from stashyard" /tmp/deploy || fail "the installed package lacks its header"

echo "== conan search and conan list"
conan search "hello" -r stash | grep -q "hello/$VERSION" || fail "conan search does not find hello/$VERSION"
conan list "hello/$VERSION:*" -r stash | grep -q "Package_ID\|da39a3ee5e6b4b0d3255bfef95601890afd80709" ||
	{ conan list "hello/$VERSION:*" -r stash; fail "conan list shows no package"; }

# nlohmann_json is header-only (one binary for every configuration), but its recipe checks the compiler settings.
CC_SETTINGS="-s compiler=gcc -s compiler.version=12 -s compiler.libcxx=libstdc++11 -s compiler.cppstd=17"

echo "== nlohmann_json from ConanCenter through the virtual repository"
conan install --requires=nlohmann_json/3.11.3 $CC_SETTINGS -r stash >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "conan install nlohmann_json"; }

echo "== Conan through the remote alone"
conan remove "*" -c >/dev/null
conan install --requires=nlohmann_json/3.11.3 $CC_SETTINGS -r stashremote >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "conan install through the remote"; }

echo "== delete"
conan remove "hello/$VERSION" -r stash -c >/tmp/remove.log 2>&1 || { cat /tmp/remove.log; fail "conan remove"; }
'
# conan search names the reference in its "not found" message too, so the server answers this one.
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$API/conan/conans/v2/conans/hello/$VERSION/_/_/latest")
[ "$code" = 404 ] || { echo "FAIL: the deleted recipe's latest revision: HTTP $code" >&2; exit 1; }
echo OK
