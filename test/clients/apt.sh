#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client apt tests against the compose stack (make compose-up): a remote of the Debian archive (its signatures
# checked against the Debian archive keyring stored as the remote's trusted keyring), apt-get update and install
# through a virtual repository that re-signs the merged indexes with its own key, a package built with dpkg-deb and
# uploaded through the virtual repository (a changed re-upload refused), installed and run, apt through the remote
# alone with the Debian keyring, and a delete. The upstream is the Debian archive with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh); by default a local repository that signs its own indexes and is seeded with a
# stand-in for jq 1.6-2.1 (its key is the remote's trusted keyring), installed through the virtual repository and
# downloaded through the remote alone, the client image coming with curl already (buildpack-deps:bookworm-curl).
#
#   test/clients/apt.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
DEBIAN=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"apt-local","format":"apt","kind":"local"}'
REMOTE=$(remote_of apt apt-upstream https://deb.debian.org/debian)
repo "{\"name\":\"apt-remote\",\"format\":\"apt\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"apt","format":"apt","kind":"virtual","virtual":{"members":["apt-local","apt-remote"],"defaultDeploy":"apt-local"}}'

echo "== the remote's trusted keyring and the virtual repository's key"
# The keyring the upstream's release files are signed with, as /work/upstream.gpg in the client containers.
if live; then
	docker run --rm "$DEBIAN" cat /usr/share/keyrings/debian-archive-keyring.gpg > "$WORK/upstream.gpg"
	CLIENT=$DEBIAN PACKAGES="curl ca-certificates"
else
	curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/upstream.gpg" "$API/apt/apt-upstream/key.gpg"
	CLIENT=buildpack-deps:bookworm-curl@sha256:47829a8a72a39ce95fd43d0676572a3e6b7488caa2d6cadae9fe90b0ff77e755 PACKAGES=jq
	echo "== seed the upstream with jq 1.6-2.1"
	if ! curl -fsS -H "Authorization: Bearer $TOKEN" "$API/apt/apt-upstream/dists/bookworm/main/binary-amd64/Packages.gz" 2>/dev/null |
		gunzip | grep -q "^Filename: .*/jq_1.6-2.1_all.deb$"; then
		docker run --rm --user "$HOST_IDS" -v "$WORK:/out" "$DEBIAN" sh -eu -c '
mkdir -p /tmp/jq/DEBIAN /tmp/jq/usr/bin
printf "%s\n" "Package: jq" "Version: 1.6-2.1" "Architecture: all" "Maintainer: Owner <owner@example.com>" \
	"Description: stands in for jq in the apt client tests" > /tmp/jq/DEBIAN/control
printf "#!/bin/sh\necho jq stand-in\n" > /tmp/jq/usr/bin/jq
chmod 755 /tmp/jq/usr/bin/jq
dpkg-deb --build --root-owner-group /tmp/jq /out/jq.deb >/dev/null
'
		code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/jq.deb" "$API/apt/apt-upstream/upload/bookworm/main/jq.deb")
		case $code in 2*) ;; *) echo "FAIL: seed jq: HTTP $code" >&2; exit 1 ;; esac
	fi
fi
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/upstream.gpg" "$API/apt/apt-remote/trusted.gpg")
[ "$code" = 204 ] || { echo "FAIL: store the trusted keyring: HTTP $code" >&2; exit 1; }
curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/stash.gpg" "$API/apt/apt/key.gpg"

VERSION=1.0.$(date +%s)
# apt sends credentials over plain http only to a machine written with http://.
MACHINE=$API

docker run --rm --network host -v "$WORK/stash.gpg:/etc/apt/keyrings/stash.gpg:ro" \
	-e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e MACHINE="$MACHINE" -e PACKAGES="$PACKAGES" "$CLIENT" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list
echo "deb [signed-by=/etc/apt/keyrings/stash.gpg] $API/apt/apt bookworm main" > /etc/apt/sources.list.d/stash.list
printf "machine %s/apt/\nlogin admin\npassword %s\n" "$MACHINE" "$TOKEN" > /etc/apt/auth.conf.d/stash.conf
chmod 600 /etc/apt/auth.conf.d/stash.conf

echo "== apt-get update and install through the virtual repository"
apt-get update -q >/tmp/update.log 2>&1 || { cat /tmp/update.log; fail "apt-get update"; }
grep -q "^W:" /tmp/update.log && { cat /tmp/update.log; fail "apt-get update warned"; }
apt-get install -y -q --no-install-recommends $PACKAGES >/dev/null || fail "install $PACKAGES"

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

echo "== apt through the remote alone, with the upstream's keyring"
docker run --rm --network host -v "$WORK/upstream.gpg:/etc/apt/keyrings/upstream.gpg:ro" -e API="$API" -e TOKEN="$TOKEN" -e MACHINE="$MACHINE" "$DEBIAN" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list
echo "deb [signed-by=/etc/apt/keyrings/upstream.gpg] $API/apt/apt-remote bookworm main" > /etc/apt/sources.list.d/remote.list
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
