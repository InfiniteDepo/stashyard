#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Go modules tests against the compose stack (make compose-up): the go command fetches modules through
# the remote, with the checksum database proxied too; a module zip built with golang.org/x/mod/zip is uploaded to
# the local repository (a changed re-upload refused, the same zip again accepted), then a program that requires it
# (and rsc.io/quote/v3 through the remote) builds through the virtual repository. The upstream is a local repository
# seeded with rsc.io/quote/v3 v3.1.0 (golang.org/x/mod, a tool of the test, comes from proxy.golang.org directly,
# and the seeded module is not in the checksum database), or proxy.golang.org with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh).
#
#   test/clients/go.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
GO=golang:1@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
# The go command sends credentials only over https, and the compose stack serves plain http: these repositories
# allow anonymous reads (uploads still authenticate).
repo '{"name":"go-local","format":"go","kind":"local","anonymousRead":true}'
. "$(dirname "$0")/upstream.sh"
REMOTE=$(remote_of go go-upstream https://proxy.golang.org)
repo "{\"name\":\"go-remote\",\"format\":\"go\",\"kind\":\"remote\",\"anonymousRead\":true,\"remote\":$REMOTE}"
# Dependencies may have known vulnerabilities, so the repository the clients use reports them instead of blocking
# (the gate itself is covered by internal/app/goproxy_test.go).
repo '{"name":"gomods","format":"go","kind":"virtual","anonymousRead":true,"virtual":{"members":["go-local","go-remote"]},"vulnerabilities":{"mode":"report-only"}}'

PROXY="$API/go/gomods"
VERSION=v1.0.$(date +%s)

docker run --rm --network host -e PROXY="$PROXY" -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e UPSTREAM="$UPSTREAM" "$GO" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export GOPROXY="$PROXY" GONOSUMDB="example.org/*" GOFLAGS=-mod=mod GOTOOLCHAIN=local GOMODCACHE=/tmp/modcache
# Where the test tool (golang.org/x/mod) comes from: through the remote, or proxy.golang.org itself when hermetic,
# whose seeded rsc.io/quote/v3 the checksum database does not know.
TOOLPROXY=$PROXY
if [ "$UPSTREAM" = hermetic ]; then TOOLPROXY=https://proxy.golang.org GONOSUMDB="$GONOSUMDB,rsc.io/*"; fi

echo "== the checksum database through the proxy"
curl -fsS "$PROXY/sumdb/sum.golang.org/supported" >/dev/null || fail "sumdb not proxied"

echo "== build a module zip (golang.org/x/mod verified against the checksum database; live, through the remote)"
mkdir -p /tmp/zipper && cd /tmp/zipper
cat > main.go <<EOF
package main

import (
	"os"

	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

func main() {
	if err := zip.CreateFromDir(os.Stdout, module.Version{Path: os.Args[1], Version: os.Args[2]}, os.Args[3]); err != nil {
		panic(err)
	}
}
EOF
go mod init zipper >/dev/null 2>&1 && GOPROXY=$TOOLPROXY go get golang.org/x/mod@v0.22.0 >/dev/null
GOPROXY=$TOOLPROXY go build -o /tmp/zip .

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with rsc.io/quote/v3 v3.1.0"
	mkdir -p /tmp/quote && cd /tmp/quote
	printf "module rsc.io/quote/v3\n\ngo 1.22\n" > go.mod
	printf "package quote\n\nfunc GlassV3() string { return \"I can eat glass.\" }\n" > quote.go
	/tmp/zip rsc.io/quote/v3 v3.1.0 . > /tmp/quote.zip
	code=$(curl -s -o /dev/null -w "%{http_code}" -u "admin:$TOKEN" -T /tmp/quote.zip "$API/go/go-upstream/rsc.io/quote/v3/@v/v3.1.0.zip")
	[ "$code" = 201 ] || fail "seed rsc.io/quote/v3: HTTP $code"
fi

mkdir -p /tmp/hello && cd /tmp/hello
printf "module example.org/hello-stash\n\ngo 1.22\n\nrequire rsc.io/quote/v3 v3.1.0\n" > go.mod
printf "package hello\n\nimport \"rsc.io/quote/v3\"\n\nfunc Hello() string { return \"hello: \" + quote.GlassV3() }\n" > hello.go
go mod tidy >/dev/null 2>&1
/tmp/zip example.org/hello-stash "$VERSION" . > /tmp/first.zip
up() { curl -s -o /dev/null -w "%{http_code}" -u "admin:$TOKEN" -T "$1" "$API/go/go-local/example.org/hello-stash/@v/$VERSION.zip"; }
[ "$(up /tmp/first.zip)" = 201 ] || fail "upload"
echo "// rebuilt" >> hello.go
/tmp/zip example.org/hello-stash "$VERSION" . > /tmp/changed.zip
[ "$(up /tmp/changed.zip)" = 409 ] || fail "re-uploading $VERSION with different content was accepted"
[ "$(up /tmp/first.zip)" = 201 ] || fail "the same zip again"

echo "== go build through the virtual repository"
go list -m -versions example.org/hello-stash | grep -q "$VERSION" || fail "go list -versions"
mkdir -p /tmp/app && cd /tmp/app
printf "module app\n\ngo 1.22\n" > go.mod
printf "package main\n\nimport (\n\t\"fmt\"\n\n\thello \"example.org/hello-stash\"\n)\n\nfunc main() { fmt.Println(hello.Hello()) }\n" > main.go
go get "example.org/hello-stash@$VERSION" >/dev/null 2>&1 || go get "example.org/hello-stash@$VERSION"
out=$(go run .)
case $out in "hello: "*) ;; *) fail "the program printed $out" ;; esac
grep -q "rsc.io/quote/v3 v3.1.0 h1:" go.sum || fail "go.sum lacks the dependency"
go mod verify >/dev/null || fail "go mod verify"
echo "OK"
'
