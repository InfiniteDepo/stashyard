#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client CRAN tests against the compose stack (make compose-up): a source package built with R CMD build and
# uploaded through a virtual repository (twice: the same file again succeeds), installed with install.packages
# through the virtual repository together with its dependency R6 from CRAN, praise installed through the remote
# alone, an older version served from CRAN's Archive, and a delete. The upstream is a local repository seeded with
# stand-ins for R6 2.6.1, R6 2.5.0 and praise 1.0.0, or CRAN (cloud.r-project.org) with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/cran.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
R=r-base:4.6.2@sha256:5e9d21c92dc45630f439aa9931212387d0852227bcfbd1615b10286c4552d12d

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"cran-local","format":"cran","kind":"local"}'
REMOTE=$(remote_of cran cran-upstream https://cloud.r-project.org)
repo "{\"name\":\"cran-remote\",\"format\":\"cran\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"crans","format":"cran","kind":"virtual","virtual":{"members":["cran-local","cran-remote"],"defaultDeploy":"cran-local"}}'

VERSION=1.0.$(date +%s)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
# R reads credentials from the repository URL.
BASE=$(echo "$API" | sed "s|://|://admin:$TOKEN@|")

echo "== R CMD build"
docker run --rm --user "$HOST_IDS" -e HOME=/tmp -e VERSION="$VERSION" -e UPSTREAM="$UPSTREAM" -v "$WORK":/out "$R" sh -eu -c '
# pkg <name> <version> <export> <R code>: a source package for the upstream.
pkg() {
	mkdir -p /tmp/seed/$1/R && cd /tmp/seed/$1
	printf "%s\n" "Package: $1" "Title: A Stand-in for $1" "Version: $2" "Author: Example Author" \
		"Maintainer: Example Author <owner@example.com>" "Description: Stands in for $1 in the CRAN client tests." \
		"License: Apache License 2.0" "Encoding: UTF-8" > DESCRIPTION
	echo "export($3)" > NAMESPACE
	echo "$4" > R/$1.R
	cd /tmp/seed && R CMD build --no-manual --no-build-vignettes $1 >/tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }
	mkdir -p /out/seed && cp $1_$2.tar.gz /out/seed/ && rm -rf /tmp/seed/$1
}
if [ "$UPSTREAM" = hermetic ]; then
	R6="R6Class <- function(classname = NULL, public = list(), ...) list(new = function() public)"
	pkg R6 2.5.0 R6Class "$R6"
	pkg R6 2.6.1 R6Class "$R6"
	pkg praise 1.0.0 praise "praise <- function(template = \"You are great!\") template"
fi
mkdir -p /tmp/stashhello/R && cd /tmp/stashhello
cat > DESCRIPTION <<EOF
Package: stashhello
Type: Package
Title: A Package for the Stashyard CRAN Client Tests
Version: $VERSION
Author: Example Author
Maintainer: Example Author <owner@example.com>
Description: Published to Stashyard by the CRAN client tests, to check uploads and installs.
License: Apache License 2.0
Imports: R6
Encoding: UTF-8
EOF
echo "export(hello)" > NAMESPACE
cat > R/hello.R <<EOF
hello <- function() {
  Greeter <- R6::R6Class("Greeter", public = list(say = function() "hello from stashyard"))
  Greeter\$new()\$say()
}
EOF
cd /tmp && R CMD build --no-manual --no-build-vignettes stashhello >/tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }
cp stashhello_$VERSION.tar.gz /out/
'

if ! live; then
	echo "== seed the upstream with R6 2.5.0 and 2.6.1 and praise 1.0.0"
	for f in "$WORK"/seed/*.tar.gz; do
		url="$API/cran/cran-upstream/src/contrib/$(basename "$f")"
		curl -fsS -o /dev/null -H "Authorization: Bearer $TOKEN" "$url" 2>/dev/null && continue
		curl -fsS -o /dev/null -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$f" "$url" ||
			{ echo "FAIL: seed $(basename "$f")" >&2; exit 1; }
	done
fi

echo "== upload"
for i in 1 2; do
	code=$(curl -s -o "$WORK/put.log" -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" \
		--data-binary "@$WORK/stashhello_$VERSION.tar.gz" "$API/cran/crans/src/contrib/stashhello_$VERSION.tar.gz")
	[ "$code" = 201 ] || { cat "$WORK/put.log"; echo "FAIL: upload $i: HTTP $code" >&2; exit 1; }
done

docker run --rm --network host -e BASE="$BASE" -e VERSION="$VERSION" "$R" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p /tmp/lib /tmp/remote-lib

echo "== install.packages through the virtual repository"
Rscript -e "install.packages(\"stashhello\", repos = \"$BASE/cran/crans\", lib = \"/tmp/lib\")" >/tmp/install.log 2>&1 ||
	{ cat /tmp/install.log; fail "install.packages"; }
grep -q "DONE (stashhello)" /tmp/install.log || { cat /tmp/install.log; fail "stashhello not installed"; }
grep -q "DONE (R6)" /tmp/install.log || { cat /tmp/install.log; fail "R6 not installed"; }
out=$(Rscript -e ".libPaths(\"/tmp/lib\"); cat(stashhello::hello(), as.character(packageVersion(\"stashhello\")))" 2>&1) ||
	{ echo "$out"; fail "running stashhello"; }
[ "$out" = "hello from stashyard $VERSION" ] || fail "stashhello printed: $out"

echo "== install.packages through the remote alone"
Rscript -e "install.packages(\"praise\", repos = \"$BASE/cran/cran-remote\", lib = \"/tmp/remote-lib\")" >/tmp/install.log 2>&1 ||
	{ cat /tmp/install.log; fail "install.packages from the remote"; }
Rscript -e ".libPaths(\"/tmp/remote-lib\"); stopifnot(nchar(praise::praise()) > 0)" >/dev/null 2>&1 || fail "praise not usable"

echo "== an older version from the Archive"
Rscript -e "download.file(\"$BASE/cran/cran-remote/src/contrib/Archive/R6/R6_2.5.0.tar.gz\", \"/tmp/R6.tar.gz\", quiet = TRUE)" ||
	fail "R6 2.5.0 from the Archive"
tar -xzOf /tmp/R6.tar.gz R6/DESCRIPTION | grep -q "^Version: 2.5.0" || fail "not R6 2.5.0"
'

echo "== delete"
url="$API/cran/crans/src/contrib/stashhello_$VERSION.tar.gz"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$url")
[ "$code" = 204 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$url")
[ "$code" = 404 ] || { echo "FAIL: deleted package still served: HTTP $code" >&2; exit 1; }
echo OK
