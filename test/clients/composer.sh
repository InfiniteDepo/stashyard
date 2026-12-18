#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Composer tests against the compose stack (make compose-up): a remote of Packagist (archives from
# GitHub through the server), composer require through a virtual repository that merges it with a local one, a
# package uploaded through the virtual repository (a changed re-upload refused), required and run, composer audit
# with Packagist disabled (answered from the server's advisory database), Composer through the remote alone, and a
# delete. The upstream is a local repository seeded with psr/log 3.0.2 and psr/container 2.0.2 (archives on the
# same host, so archives from GitHub are tested only live), or Packagist with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh).
#
#   test/clients/composer.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
COMPOSER=composer:2@sha256:7300b1d7254fa3d1db0d6b30f006f7898fc768f28db6720607cb66e59566032f

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
fail() { echo "FAIL: $*" >&2; exit 1; }
repo '{"name":"php-local","format":"composer","kind":"local"}'
. "$(dirname "$0")/upstream.sh"
REMOTE=$(remote_of composer php-upstream https://repo.packagist.org)
repo "{\"name\":\"php-remote\",\"format\":\"composer\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"php","format":"composer","kind":"virtual","virtual":{"members":["php-local","php-remote"],"defaultDeploy":"php-local"}}'

VERSION=1.0.$(date +%s)
WORK=$(mktemp -d)
# Composer writes $WORK/app as the container's user (root on a rootful Docker), so remove it from a container too
# (with rm as the entrypoint: the image's own entrypoint takes "rm" for Composer's alias of "remove"). Running
# Composer as the calling user instead would fail on a rootless Docker, where that user cannot write the mount.
# "|| true" keeps a failure there (reported on stderr) from ending the trap before rm -rf "$WORK" under set -e.
trap 'docker run --rm --entrypoint rm -v "$WORK:/work" "$COMPOSER" -rf /work/app || true; rm -rf "$WORK"' EXIT

# A package archive: composer.json and a class.
archive() {
	python3 - "$1" "$2" <<EOF
import sys, zipfile
note, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w") as z:
    z.writestr("composer.json", '{"name":"example-org/hello","description":"a test package","version":"$VERSION",'
               '"autoload":{"psr-4":{"ExampleOrg\\\\\\\\Hello\\\\\\\\":"src/"}}}')
    z.writestr("src/Greeter.php", "<?php\nnamespace ExampleOrg\\\\Hello;\n// " + note + "\n"
               "class Greeter { public static function hi(): string { return 'hello from stashyard'; } }\n")
EOF
}
upload() {
	curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$1" "$API/composer/php/hello.zip"
}

if ! live; then
	echo "== seed the upstream with psr/log 3.0.2 and psr/container 2.0.2"
	# <name> <version> <namespace> <interface>: a package archive with the interface, the same bytes on every run.
	seed() {
		python3 - "$1" "$2" "$3" "$4" "$WORK/seed.zip" <<'EOF'
import json, sys, zipfile
name, version, ns, iface, out = sys.argv[1:]
with zipfile.ZipFile(out, "w") as z:
    for path, body in (("composer.json", json.dumps({"name": name, "version": version, "autoload": {"psr-4": {ns + "\\": "src/"}}})),
                       ("src/" + iface + ".php", "<?php\nnamespace " + ns + ";\ninterface " + iface + " {}\n")):
        z.writestr(zipfile.ZipInfo(path, (2020, 1, 1, 0, 0, 0)), body)
EOF
		code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/seed.zip" \
			"$API/composer/php-upstream/seed.zip")
		[ "$code" = 201 ] || fail "seed $1: HTTP $code"
	}
	seed psr/log 3.0.2 'Psr\Log' LoggerInterface
	seed psr/container 2.0.2 'Psr\Container' ContainerInterface
fi

echo "== upload a package"
archive first "$WORK/hello.zip"
[ "$(upload "$WORK/hello.zip")" = 201 ] || fail "upload"
[ "$(upload "$WORK/hello.zip")" = 201 ] || fail "a retried upload was refused"
archive changed "$WORK/changed.zip"
[ "$(upload "$WORK/changed.zip")" = 409 ] || fail "re-uploading $VERSION with different content was not refused"

# composer audit reads advisories from the server: one for exactly this version.
python3 - "$WORK/feed.zip" <<EOF
import json, sys, zipfile
rec = {"id": "GHSA-stsh-0000-0001", "aliases": ["CVE-2026-99999"], "modified": "2026-11-01T00:00:00Z",
       "summary": "Test advisory for example-org/hello", "database_specific": {"severity": "HIGH"},
       "affected": [{"package": {"ecosystem": "Packagist", "name": "example-org/hello"}, "versions": ["$VERSION"]}]}
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("r.json", json.dumps(rec))
EOF

# Composer setup in a container: credentials for the server and plain http (the compose stack has no TLS).
SETUP='
fail() { echo "FAIL: $*" >&2; exit 1; }
HOST=$(echo "$API" | sed "s|^[a-z]*://||; s|/.*||")
composer config -g --no-interaction http-basic."$HOST" admin "$TOKEN"
composer config -g --no-interaction secure-http false
project() {
	mkdir -p "$1" && cd "$1"
	printf "{\"repositories\": [{\"type\": \"composer\", \"url\": \"%s\"}, {\"packagist.org\": false}], \"config\": {\"secure-http\": false}}\n" "$2" > composer.json
}
'

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -v "$WORK:/work" "$COMPOSER" sh -eu -c "$SETUP"'
project /work/app "$API/composer/php"

echo "== composer require through the virtual repository"
composer require --no-interaction --no-progress psr/log:^3 >/tmp/require.log 2>&1 || { cat /tmp/require.log; fail "require psr/log"; }
[ -f vendor/psr/log/src/LoggerInterface.php ] || fail "psr/log is not installed"

echo "== require and run the uploaded package"
composer require --no-interaction --no-progress "example-org/hello:$VERSION" >/tmp/require.log 2>&1 || { cat /tmp/require.log; fail "require example-org/hello"; }
[ "$(php -r "require \"vendor/autoload.php\"; echo ExampleOrg\\Hello\\Greeter::hi();")" = "hello from stashyard" ] || fail "the package did not run"
'

echo "== composer audit with Packagist disabled"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/feed.zip" \
	"$API/api/v1/vulnerabilities/import?feed=Packagist")
[ "$code" = 200 ] || fail "import the test advisory: HTTP $code"
sleep 2 # every node drops its cached advisories when the import's notification reaches it
docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -v "$WORK:/work" "$COMPOSER" sh -eu -c "$SETUP"'
cd /work/app
if composer audit --no-interaction --locked --format=plain >/tmp/audit.log 2>&1; then cat /tmp/audit.log; fail "composer audit found nothing"; fi
grep -q "CVE-2026-99999" /tmp/audit.log || { cat /tmp/audit.log; fail "composer audit does not name the advisory"; }
'

echo "== Composer through the remote alone"
docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" "$COMPOSER" sh -eu -c "$SETUP"'
project /remote "$API/composer/php-remote"
composer require --no-interaction --no-progress psr/container:^2 >/tmp/require.log 2>&1 || { cat /tmp/require.log; fail "require through the remote"; }
[ -f vendor/psr/container/src/ContainerInterface.php ] || fail "psr/container is not installed"
'

echo "== delete"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/composer/php/dists/example-org/hello/$VERSION.zip")
[ "$code" = 204 ] || fail "delete: HTTP $code"
if curl -fsS -H "Authorization: Bearer $TOKEN" "$API/composer/php-local/p2/example-org/hello.json" 2>/dev/null | grep -q "$VERSION"; then
	fail "a deleted package is still listed"
fi
echo "OK"
