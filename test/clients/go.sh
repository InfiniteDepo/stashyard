#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Go modules tests against the compose stack (make compose-up): the go command fetches modules from
# proxy.golang.org through the remote, with the checksum database proxied too; a module zip built with
# golang.org/x/mod/zip is uploaded to the local repository (a changed re-upload refused, the same zip again
# accepted), then a program that requires it builds through the virtual repository.
#
#   test/clients/go.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
GO=golang:1

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
# The go command sends credentials only over https, and the compose stack serves plain http: these repositories
# allow anonymous reads (uploads still authenticate).
repo '{"name":"go-local","format":"go","kind":"local","anonymousRead":true}'
repo '{"name":"go-remote","format":"go","kind":"remote","anonymousRead":true,"remote":{"url":"https://proxy.golang.org"}}'
# Dependencies may have known vulnerabilities, so the repository the clients use reports them instead of blocking
# (the gate itself is covered by internal/app/goproxy_test.go).
repo '{"name":"gomods","format":"go","kind":"virtual","anonymousRead":true,"virtual":{"members":["go-local","go-remote"]},"vulnerabilities":{"mode":"report-only"}}'

PROXY="$API/go/gomods"
VERSION=v1.0.$(date +%s)

docker run --rm --network host -e PROXY="$PROXY" -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" "$GO" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export GOPROXY="$PROXY" GONOSUMDB="example.org/*" GOFLAGS=-mod=mod GOTOOLCHAIN=local GOMODCACHE=/tmp/modcache

echo "== the checksum database through the proxy"
curl -fsS "$PROXY/sumdb/sum.golang.org/supported" >/dev/null || fail "sumdb not proxied"

echo "== build a module zip (golang.org/x/mod comes through the remote, verified against the checksum database)"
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
go mod init zipper >/dev/null 2>&1 && go get golang.org/x/mod@v0.22.0 >/dev/null
go build -o /tmp/zip .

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
