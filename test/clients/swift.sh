#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Swift package registry tests against the compose stack (make compose-up). SwiftPM logs in to
# registries only over https, so an nginx container terminates TLS for registry.example.org:8443 with a throwaway
# self-signed certificate that the Swift container trusts. Covered: swift package-registry login and publish
# through a virtual repository (once: the CLI rebuilds the source archive on each publish, and the zip's
# timestamps differ, so a second publish is different content; the Go tests cover an unchanged republish); an app
# depending on the published package and on apple.swift-collections from GitHub (through a remote whose upstream
# is github.com), resolved, built and run; swift-collections through the remote alone; and a delete.
#
#   test/clients/swift.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
SWIFT=swift:6.4
NGINX=nginx:1-alpine
HOST=registry.example.org
PORT=8443
PROXY=stashyard-swift-tls
WORK=$(mktemp -d)
trap 'docker rm -f "$PROXY" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) fail "create repository: HTTP $code" ;; esac
}
repo '{"name":"swift-local","format":"swift","kind":"local"}'
repo '{"name":"swift-remote","format":"swift","kind":"remote","remote":{"url":"https://github.com"}}'
repo '{"name":"swifts","format":"swift","kind":"virtual","virtual":{"members":["swift-local","swift-remote"],"defaultDeploy":"swift-local"}}'

echo "== a TLS proxy for $HOST:$PORT"
UPSTREAM=$(echo "$API" | sed "s|^[a-z]*://||; s|/.*||")
mkdir "$WORK/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" \
	-keyout "$WORK/certs/key.pem" -out "$WORK/certs/cert.pem" 2>/dev/null
chmod 644 "$WORK/certs/key.pem" # read by nginx in its container; the key is throwaway
cat > "$WORK/nginx.conf" <<EOF
events {}
http {
	client_max_body_size 0;
	server {
		listen $PORT ssl;
		server_name $HOST;
		ssl_certificate /certs/cert.pem;
		ssl_certificate_key /certs/key.pem;
		location / {
			proxy_pass http://$UPSTREAM;
			proxy_set_header Host \$http_host;
			proxy_set_header X-Forwarded-Proto https;
			proxy_buffering off;
			proxy_read_timeout 300s;
		}
	}
}
EOF
docker run -d --name "$PROXY" --network host -v "$WORK/certs:/certs:ro" -v "$WORK/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX" >/dev/null
for _ in $(seq 30); do
	curl -sk -o /dev/null --resolve "$HOST:$PORT:127.0.0.1" "https://$HOST:$PORT/healthz" && break
	sleep 1
done

VERSION=1.0.$(date +%s)
docker run --rm --network host --add-host "$HOST:127.0.0.1" -v "$WORK/certs/cert.pem:/certs/cert.pem:ro" \
	-e TOKEN="$TOKEN" -e VERSION="$VERSION" -e REGISTRY="https://$HOST:$PORT/swift" "$SWIFT" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
cp /certs/cert.pem /usr/local/share/ca-certificates/stashyard-test.crt && update-ca-certificates >/dev/null 2>&1
# swift package archive-source (run by publish) needs zip; curl checks a publish the CLI aborted after.
(apt-get update -qq && apt-get install -y -qq zip unzip curl) >/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "install zip"; }
# SwiftPM keeps registry credentials in ~/.netrc: an API key (here the bootstrap token) as a token.
# (Foundation on Linux can abort as login exits, after it has stored the credentials.)
swift package-registry login "$REGISTRY/swifts" --token "$TOKEN" --no-confirm >/tmp/login.log 2>&1 ||
	grep -q "registry.example.org" ~/.netrc || { cat /tmp/login.log; fail "login"; }

echo "== swift package-registry publish"
mkdir -p /tmp/LinkedList/Sources/LinkedList && cd /tmp/LinkedList
cat > Package.swift <<EOF
// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "LinkedList", products: [.library(name: "LinkedList", targets: ["LinkedList"])],
                      targets: [.target(name: "LinkedList")])
EOF
echo "public let hello = \"hello from stashyard\"" > Sources/LinkedList/LinkedList.swift
echo "{\"description\":\"A test package\",\"repositoryURLs\":[\"https://github.com/mona/LinkedList.git\"]}" > package-metadata.json
# Foundation on Linux can abort (a _MultiHandle retain count) as the CLI exits, after the release is published:
# such an abort counts as a publish if the registry has the release, and is retried (up to 3 times) if not. Any
# other failure (a refused publish) fails at once.
publish() {
	for attempt in 1 2 3; do
		rm -rf "$1" && mkdir -p "$1"
		rc=0
		swift package-registry publish mona.LinkedList "$VERSION" --url "$REGISTRY/swifts" --scratch-directory "$1" >/tmp/publish.log 2>&1 || rc=$?
		[ "$rc" = 0 ] && return 0
		cat /tmp/publish.log
		if [ "$rc" -lt 128 ] && ! grep -q "non-zero retain count" /tmp/publish.log; then
			return 1
		fi
		curl -sf -o /dev/null -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.swift.registry.v1+json" \
			"$REGISTRY/swifts/mona/linkedlist/$VERSION" && { echo "(the CLI aborted after publishing; the release is stored)"; return 0; }
		echo "publish aborted before the release was stored (attempt $attempt)"
	done
	return 1
}
publish /tmp/scratch1 || fail "publish"

echo "== resolve, build and run an app through the virtual repository"
mkdir -p /tmp/app/Sources/App && cd /tmp/app
cat > Package.swift <<EOF
// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "App",
    dependencies: [
        .package(id: "mona.LinkedList", exact: "$VERSION"),
        .package(id: "apple.swift-collections", exact: "1.1.4"),
    ],
    targets: [.executableTarget(name: "App", dependencies: [.product(name: "LinkedList", package: "mona.LinkedList")])])
EOF
echo "import LinkedList; print(hello)" > Sources/App/main.swift
swift package-registry set "$REGISTRY/swifts"
swift package resolve --cache-path /tmp/cache1 >/tmp/resolve.log 2>&1 || { cat /tmp/resolve.log; fail "resolve"; }
grep -q "\"identity\" : \"apple.swift-collections\"" Package.resolved || { cat Package.resolved; fail "swift-collections not resolved from the registry"; }
grep -q "\"kind\" : \"registry\"" Package.resolved || { cat Package.resolved; fail "no registry pins"; }
out=$(swift run --cache-path /tmp/cache1 App 2>/tmp/run.log) || { cat /tmp/run.log; fail "swift run"; }
[ "$out" = "hello from stashyard" ] || fail "the app printed: $out"

echo "== swift-collections through the remote alone"
mkdir -p /tmp/remote/Sources/R && cd /tmp/remote
cat > Package.swift <<EOF
// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "R", dependencies: [.package(id: "apple.swift-collections", from: "1.1.0")],
    targets: [.target(name: "R", dependencies: [.product(name: "DequeModule", package: "apple.swift-collections")])])
EOF
echo "import DequeModule" > Sources/R/r.swift
swift package-registry set "$REGISTRY/swift-remote"
swift package resolve --cache-path /tmp/cache2 >/tmp/resolve.log 2>&1 || { cat /tmp/resolve.log; fail "resolve from the remote"; }
grep -q "\"identity\" : \"apple.swift-collections\"" Package.resolved || { cat Package.resolved; fail "swift-collections not resolved from the remote"; }
'

echo "== delete"
url="$API/swift/swifts/mona/linkedlist/$VERSION"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$url")
[ "$code" = 204 ] || fail "delete: HTTP $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$url.zip")
[ "$code" = 404 ] || fail "deleted archive still served: HTTP $code"
echo OK
