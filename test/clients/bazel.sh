#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Bazel tests against the compose stack (make compose-up), with Bazel's own Bzlmod resolution: two
# versions of a module published through a virtual repository (the source archive itself, then multipart, twice:
# an unchanged publish succeeds; one with MODULE.bazel in a top directory, as git archive makes it, one at the
# top), the newest built with bazel build with a dependency from the upstream through the same virtual repository
# (its source archive downloaded through the server), an older version pinned, credentials from ~/.netrc, a build
# refused without them, and a module built from the upstream through the remote alone. Bazel resolves its own
# built-in modules' dependencies (rules_cc, platforms and others) from the Bazel Central Registry, listed after
# the server's registry as the Set me up snippet does. The upstream is a local repository seeded with a stash_up
# module, or bcr.bazel.build with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh), where the dependency is
# bazel_skylib.
#
#   test/clients/bazel.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
BAZEL=gcr.io/bazel-public/bazel:9.0.0@sha256:f8a62228137c2decd2a72d609d6e5fbb8074287ce9b6630dc665a94246abc51a

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"bazel-local","format":"bazel","kind":"local"}'
REMOTE=$(remote_of bazel bazel-upstream https://bcr.bazel.build)
repo "{\"name\":\"bazel-remote\",\"format\":\"bazel\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"bazels","format":"bazel","kind":"virtual","virtual":{"members":["bazel-local","bazel-remote"],"defaultDeploy":"bazel-local"}}'

NAME=stash$(date +%s)
if live; then
	# A dependency from the Bazel Central Registry, and a target of it a genrule can read.
	DEP=bazel_skylib DEP_VERSION=1.7.1 DEP_TARGET=@bazel_skylib//lib:paths DEP_TEXT="def _basename"
else
	DEP=stash_up DEP_VERSION=1.0.0 DEP_TARGET=@stash_up//:up.txt DEP_TEXT="stash_up from the upstream"
fi

docker run --rm --network host --entrypoint sh -e API="$API" -e TOKEN="$TOKEN" -e NAME="$NAME" -e UPSTREAM="$UPSTREAM" \
	-e DEP="$DEP" -e DEP_VERSION="$DEP_VERSION" -e DEP_TARGET="$DEP_TARGET" -e DEP_TEXT="$DEP_TEXT" "$BAZEL" -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
cd /tmp
# module <name> <version> <top directory or ""> <MODULE.bazel lines after module()> <BUILD.bazel>: a source archive in
# /tmp/dist, byte for byte the same on every run.
module() {
	rm -rf /tmp/src && mkdir -p "/tmp/src/$3" /tmp/dist
	printf "module(\n    name = \"%s\",\n    version = \"%s\",\n)\n%s\n" "$1" "$2" "$4" >"/tmp/src/$3/MODULE.bazel"
	printf "%s\n" "$5" >"/tmp/src/$3/BUILD.bazel"
	echo "$1 $2" >"/tmp/src/$3/version.txt"
	top=${3:-.}
	tar -C /tmp/src --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "$top" | gzip -n >"/tmp/dist/$1-$2.tar.gz"
}
# publish <file> <repository> [multipart]: the HTTP status of a publish.
publish() {
	if [ "${3-}" = multipart ]; then
		curl -s -o /tmp/publish.out -w "%{http_code}" -H "Authorization: Bearer $TOKEN" -F "file=@$1" "$API/bazel/$2/api/modules"
	else
		curl -s -o /tmp/publish.out -w "%{http_code}" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/gzip" \
			--data-binary "@$1" "$API/bazel/$2/api/modules"
	fi
}
# workspace <dir> <registry> <bazel_dep lines> <genrule srcs>: a root module that builds //:out from srcs.
workspace() {
	rm -rf "$1" && mkdir -p "$1"
	printf "common --registry=%s\ncommon --registry=https://bcr.bazel.build\n" "$2" >"$1/.bazelrc"
	printf "module(name = \"consumer\")\n%s\n" "$3" >"$1/MODULE.bazel"
	printf "genrule(\n    name = \"out\",\n    srcs = [%s],\n    outs = [\"out.txt\"],\n    cmd = \"cat \$(SRCS) > \$@\",\n)\n" "$4" >"$1/BUILD.bazel"
}
# build <dir>: bazel build //:out in dir, its output in /tmp/out.txt.
build() {
	(cd "$1" && bazel build //:out >/tmp/bazel.log 2>&1) || return 1
	rm -f /tmp/out.txt && cp "$1/bazel-bin/out.txt" /tmp/out.txt
}

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with stash_up 1.0.0"
	module stash_up 1.0.0 stash_up-1.0.0 "" "genrule(name = \"up\", outs = [\"up.txt\"], cmd = \"echo stash_up from the upstream > \$@\", visibility = [\"//visibility:public\"])"
	code=$(publish /tmp/dist/stash_up-1.0.0.tar.gz bazel-upstream)
	[ "$code" = 201 ] || { cat /tmp/publish.out; fail "seed the upstream: HTTP $code"; }
fi

echo "== publish two versions (the archive itself, then multipart, twice)"
module "$NAME" 1.0.0 "$NAME-1.0.0" "" "genrule(name = \"lib\", srcs = [\"version.txt\"], outs = [\"lib.txt\"], cmd = \"cat \$< > \$@\", visibility = [\"//visibility:public\"])"
code=$(publish "/tmp/dist/$NAME-1.0.0.tar.gz" bazels)
[ "$code" = 201 ] || { cat /tmp/publish.out; fail "publish 1.0.0: HTTP $code"; }
module "$NAME" 1.1.0 "" "bazel_dep(name = \"$DEP\", version = \"$DEP_VERSION\")" \
	"genrule(name = \"lib\", srcs = [\"version.txt\", \"$DEP_TARGET\"], outs = [\"lib.txt\"], cmd = \"cat \$(SRCS) > \$@\", visibility = [\"//visibility:public\"])"
for i in 1 2; do
	code=$(publish "/tmp/dist/$NAME-1.1.0.tar.gz" bazels multipart)
	[ "$code" = 201 ] || { cat /tmp/publish.out; fail "publish 1.1.0 ($i): HTTP $code"; }
done

echo "== bazel build without credentials (refused)"
workspace /tmp/w0 "$API/bazel/bazels" "bazel_dep(name = \"$NAME\", version = \"1.1.0\")" "\"@$NAME//:lib\""
build /tmp/w0 && fail "built without credentials"
grep -q "401" /tmp/bazel.log || { cat /tmp/bazel.log; fail "no 401 without credentials"; }

echo "== bazel build (the newest, with a dependency from the upstream), credentials from ~/.netrc"
HOST=$(echo "$API" | sed -e "s|^[a-z]*://||" -e "s|[:/].*||")
printf "machine %s\nlogin admin\npassword %s\n" "$HOST" "$TOKEN" >"$HOME/.netrc"
chmod 600 "$HOME/.netrc"
workspace /tmp/w1 "$API/bazel/bazels" "bazel_dep(name = \"$NAME\", version = \"1.1.0\")" "\"@$NAME//:lib\""
build /tmp/w1 || { cat /tmp/bazel.log; fail "bazel build"; }
grep -q "^$NAME 1.1.0\$" /tmp/out.txt || { cat /tmp/bazel.log /tmp/out.txt; fail "1.1.0 not built"; }
grep -q "$DEP_TEXT" /tmp/out.txt || { cat /tmp/bazel.log /tmp/out.txt; fail "the dependency was not built"; }
grep -q "$API/bazel/bazels/modules/$NAME/1.1.0/source.json" /tmp/w1/MODULE.bazel.lock ||
	{ cat /tmp/w1/MODULE.bazel.lock; fail "the lockfile does not record the registry"; }

echo "== bazel build (an older version, pinned)"
workspace /tmp/w2 "$API/bazel/bazels" "bazel_dep(name = \"$NAME\", version = \"1.0.0\")" "\"@$NAME//:lib\""
build /tmp/w2 || { cat /tmp/bazel.log; fail "bazel build 1.0.0"; }
grep -qx "$NAME 1.0.0" /tmp/out.txt || { cat /tmp/out.txt; fail "1.0.0 not built"; }

echo "== a module from the upstream through the remote alone"
workspace /tmp/w3 "$API/bazel/bazel-remote" "bazel_dep(name = \"$DEP\", version = \"$DEP_VERSION\")" "\"$DEP_TARGET\""
build /tmp/w3 || { cat /tmp/bazel.log; fail "bazel build from the remote"; }
grep -q "$DEP_TEXT" /tmp/out.txt || { cat /tmp/out.txt; fail "not built from the remote"; }
echo "Bazel tests passed"
'
