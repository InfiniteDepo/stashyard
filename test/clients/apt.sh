#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client apt tests against the compose stack (make compose-up): a remote of the Debian archive (its signatures
# checked against the Debian archive keyring stored as the remote's trusted keyring), apt-get update and install
# through a virtual repository that re-signs the merged indexes with its own key, a package built with dpkg-deb and
# uploaded through the virtual repository (a changed re-upload refused), installed and run, apt through the remote
# alone with the Debian keyring, and a delete.
#
#   test/clients/apt.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
DEBIAN=debian:bookworm-slim
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"apt-local","format":"apt","kind":"local"}'
repo '{"name":"apt-remote","format":"apt","kind":"remote","remote":{"url":"https://deb.debian.org/debian"}}'
repo '{"name":"apt","format":"apt","kind":"virtual","virtual":{"members":["apt-local","apt-remote"],"defaultDeploy":"apt-local"}}'

echo "== the remote's trusted keyring and the virtual repository's key"
docker run --rm "$DEBIAN" cat /usr/share/keyrings/debian-archive-keyring.gpg > "$WORK/debian.gpg"
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/debian.gpg" "$API/apt/apt-remote/trusted.gpg")
[ "$code" = 204 ] || { echo "FAIL: store the trusted keyring: HTTP $code" >&2; exit 1; }
curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/stash.gpg" "$API/apt/apt/key.gpg"

VERSION=1.0.$(date +%s)
# apt sends credentials over plain http only to a machine written with http://.
MACHINE=$API

docker run --rm --network host -v "$WORK/stash.gpg:/etc/apt/keyrings/stash.gpg:ro" \
	-e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e MACHINE="$MACHINE" "$DEBIAN" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list
echo "deb [signed-by=/etc/apt/keyrings/stash.gpg] $API/apt/apt bookworm main" > /etc/apt/sources.list.d/stash.list
printf "machine %s/apt/\nlogin admin\npassword %s\n" "$MACHINE" "$TOKEN" > /etc/apt/auth.conf.d/stash.conf
chmod 600 /etc/apt/auth.conf.d/stash.conf

echo "== apt-get update and install through the virtual repository"
apt-get update -q >/tmp/update.log 2>&1 || { cat /tmp/update.log; fail "apt-get update"; }
grep -q "^W:" /tmp/update.log && { cat /tmp/update.log; fail "apt-get update warned"; }
apt-get install -y -q --no-install-recommends curl ca-certificates >/dev/null || fail "install curl"

echo "== build and upload a package"
mkdir -p /tmp/pkg/DEBIAN /tmp/pkg/usr/bin
cat > /tmp/pkg/DEBIAN/control <<EOF
Package: hello-stash
Version: $VERSION
Architecture: all
Maintainer: Owner <owner@example.com>
Depends: curl
Description: says hello from Stashyard
EOF
printf "#!/bin/sh\necho hello from stashyard\n" > /tmp/pkg/usr/bin/hello-stash
chmod 755 /tmp/pkg/usr/bin/hello-stash
dpkg-deb --build --root-owner-group /tmp/pkg /tmp/hello.deb >/dev/null
upload() { curl -fsS -o /dev/null -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$1" "$API/apt/apt/upload/bookworm/main/hello-stash.deb"; }
upload /tmp/hello.deb || fail "upload"
upload /tmp/hello.deb || fail "a retried upload was refused"
cp /tmp/hello.deb /tmp/first.deb
echo "# changed" >> /tmp/pkg/usr/bin/hello-stash
dpkg-deb --build --root-owner-group /tmp/pkg /tmp/hello.deb >/dev/null
if upload /tmp/hello.deb 2>/dev/null; then fail "re-uploading $VERSION with different content was accepted"; fi

echo "== install the uploaded package"
apt-get update -q >/dev/null || fail "apt-get update after the upload"
apt-cache policy hello-stash | grep -q "$VERSION" || fail "the package is not listed"
apt-get install -y -q hello-stash >/dev/null || fail "install hello-stash"
[ "$(hello-stash)" = "hello from stashyard" ] || fail "hello-stash did not run"
mkdir -m 777 /tmp/dl && cd /tmp/dl && apt-get download -q hello-stash >/dev/null || fail "download hello-stash"
cmp -s /tmp/dl/hello-stash_${VERSION}_all.deb /tmp/first.deb || fail "the downloaded package differs"
'

echo "== apt through the remote alone, with the Debian keyring"
docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e MACHINE="$MACHINE" "$DEBIAN" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list
echo "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] $API/apt/apt-remote bookworm main" > /etc/apt/sources.list.d/remote.list
printf "machine %s/apt/\nlogin admin\npassword %s\n" "$MACHINE" "$TOKEN" > /etc/apt/auth.conf.d/stash.conf
chmod 600 /etc/apt/auth.conf.d/stash.conf
apt-get update -q >/dev/null || fail "apt-get update through the remote"
cd /tmp && apt-get download -q jq >/dev/null || fail "download jq"
ls /tmp/jq_*.deb >/dev/null || fail "jq was not downloaded"
'

echo "== delete"
P=$(curl -fsS -H "Authorization: Bearer $TOKEN" "$API/apt/apt-local/dists/bookworm/main/binary-amd64/Packages.gz" | gunzip |
	sed -n "s/^Filename: \(.*hello-stash_${VERSION}_all.deb\)$/\1/p")
[ -n "$P" ] || { echo "FAIL: the package is not in the local Packages" >&2; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/apt/apt/$P")
[ "$code" = 204 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
if curl -fsS -H "Authorization: Bearer $TOKEN" "$API/apt/apt-local/dists/bookworm/main/binary-amd64/Packages.gz" | gunzip | grep -q "$VERSION"; then
	echo "FAIL: a deleted package is still listed" >&2
	exit 1
fi
echo "OK"
