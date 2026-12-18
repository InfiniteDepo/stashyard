#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client CocoaPods tests against the compose stack (make compose-up): a pod uploaded as a .tar.gz with its
# podspec, installed with pod install from a virtual repository's CDN source together with Then 3.0.0 from the
# upstream, Then installed through the remote alone, and a delete. pod install runs on Linux without integrating an
# Xcode project (it resolves and downloads the pods). The upstream is a local repository (a CDN source) seeded with
# Then 3.0.0 (a podspec and a source archive of its own), or the CocoaPods trunk (cdn.cocoapods.org, Then's source
# fetched as a GitHub tarball through the server) with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/cocoapods.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
RUBY=ruby:3.3@sha256:b4412f52b305201f13b9e4b7c6b3596b9cdc8c86de7c5ded37baa4af80ac2da9

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"pods-local","format":"cocoapods","kind":"local"}'
REMOTE=$(remote_of cocoapods pods-upstream https://cdn.cocoapods.org)
repo "{\"name\":\"pods-remote\",\"format\":\"cocoapods\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"pods","format":"cocoapods","kind":"virtual","virtual":{"members":["pods-local","pods-remote"],"defaultDeploy":"pods-local"}}'

VERSION=1.0.$(date +%s)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if ! live; then
	echo "== seed the upstream with Then 3.0.0"
	seed="$API/cocoapods/pods-upstream/pods/Then/3.0.0/Then-3.0.0.tar.gz"
	code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$seed")
	if [ "$code" != 200 ]; then
		mkdir -p "$WORK/Then/Sources/Then"
		echo 'public protocol Then {}' > "$WORK/Then/Sources/Then/Then.swift"
		cat > "$WORK/Then/Then.podspec.json" <<EOF
{
  "name": "Then",
  "version": "3.0.0",
  "summary": "A stand-in for Then in the Stashyard client tests.",
  "homepage": "https://registry.example.org/then",
  "license": "MIT",
  "authors": {"Example": "owner@example.com"},
  "platforms": {"ios": "13.0"},
  "swift_versions": "5.0",
  "source": {"http": "https://registry.example.org/Then.tar.gz"},
  "source_files": "Sources/Then/*.swift"
}
EOF
		tar -C "$WORK/Then" -czf "$WORK/Then.tar.gz" Then.podspec.json Sources
		code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$WORK/Then.tar.gz" "$seed")
		[ "$code" = 201 ] || { echo "FAIL: seed the upstream: HTTP $code" >&2; exit 1; }
	fi
fi

echo "== upload a pod"
mkdir -p "$WORK/StashHello/Sources"
echo 'public let hello = "hello from stashyard"' > "$WORK/StashHello/Sources/Hello.swift"
cat > "$WORK/StashHello/StashHello.podspec.json" <<EOF
{
  "name": "StashHello",
  "version": "$VERSION",
  "summary": "A pod for the Stashyard client tests.",
  "homepage": "https://registry.example.org/stash-hello",
  "license": "Apache-2.0",
  "authors": {"Example": "owner@example.com"},
  "platforms": {"ios": "13.0"},
  "swift_versions": "5.0",
  "source": {"http": "https://registry.example.org/StashHello.tar.gz"},
  "source_files": "Sources/*.swift"
}
EOF
tar -C "$WORK/StashHello" -czf "$WORK/StashHello.tar.gz" StashHello.podspec.json Sources
put="$API/cocoapods/pods/pods/StashHello/$VERSION/StashHello-$VERSION.tar.gz"
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$WORK/StashHello.tar.gz" "$put")
[ "$code" = 201 ] || { echo "FAIL: upload: HTTP $code" >&2; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$WORK/StashHello.tar.gz" "$put")
[ "$code" = 201 ] || { echo "FAIL: upload again: HTTP $code" >&2; exit 1; }

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" "$RUBY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
(apt-get update -qq && apt-get install -y -qq rsync) >/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "install rsync"; }
gem install --no-document cocoapods >/tmp/gem.log 2>&1 || { cat /tmp/gem.log; fail "install cocoapods"; }
# CocoaPods reads credentials from ~/.netrc: the user name and an API key (here the bootstrap token).
host=$(echo "$API" | sed -E "s#^[a-z]+://([^:/]+).*#\1#")
printf "machine %s login admin password %s\n" "$host" "$TOKEN" > ~/.netrc
chmod 600 ~/.netrc

project() {
	rm -rf /tmp/app ~/.cocoapods/repos ~/Library/Caches/CocoaPods ~/.cache/CocoaPods
	mkdir -p /tmp/app && cd /tmp/app
	ruby -e "require \"xcodeproj\"; p = Xcodeproj::Project.new(\"App.xcodeproj\"); p.new_target(:application, \"App\", :ios, \"13.0\"); p.save"
	cat > Podfile <<EOF
source "$API/cocoapods/$1/"
platform :ios, "13.0"
install! "cocoapods", integrate_targets: false
target "App" do
$2
end
EOF
}

echo "== pod install through the virtual repository"
project pods "  pod \"StashHello\", \"$VERSION\"
  pod \"Then\", \"3.0.0\""
pod install --allow-root >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "pod install"; }
grep -q "hello from stashyard" Pods/StashHello/Sources/Hello.swift || { cat /tmp/install.log; fail "StashHello not installed"; }
[ -f Pods/Then/Sources/Then/Then.swift ] || { cat /tmp/install.log; fail "Then not installed"; }
grep -q "StashHello ($VERSION)" Podfile.lock || fail "Podfile.lock lacks StashHello $VERSION"

echo "== pod install through the remote alone"
project pods-remote "  pod \"Then\", \"3.0.0\""
pod install --allow-root >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "pod install from the remote"; }
[ -f Pods/Then/Sources/Then/Then.swift ] || { cat /tmp/install.log; fail "Then not installed from the remote"; }
'

echo "== delete"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$put")
[ "$code" = 200 ] || [ "$code" = 204 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$put")
[ "$code" = 404 ] || { echo "FAIL: deleted archive still served: HTTP $code" >&2; exit 1; }
echo OK
