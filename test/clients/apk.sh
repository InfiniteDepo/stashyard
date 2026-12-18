#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client apk tests against the compose stack (make compose-up): a remote of the Alpine mirror (its index
# signatures checked against the Alpine keys stored as the remote's trusted keys), apk update and add through a
# virtual repository that re-signs the merged indexes with its own key, a package built with abuild and uploaded
# through the virtual repository (a changed re-upload refused), installed and run, apk through the remote alone with
# the Alpine keys, and a delete. The upstream is the Alpine mirror with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh); by default a local repository that signs its own indexes and is seeded with a
# stand-in for jq 1.7.1-r0 (its key is the remote's trusted key), added through the virtual repository and fetched
# through the remote alone. abuild and curl, which the test itself needs, then come from the Alpine mirror directly.
#
#   test/clients/apk.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
ALPINE=alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"apk-local","format":"apk","kind":"local"}'
REMOTE=$(remote_of apk apk-upstream https://dl-cdn.alpinelinux.org/alpine)
repo "{\"name\":\"apk-remote\",\"format\":\"apk\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"apk","format":"apk","kind":"virtual","virtual":{"members":["apk-local","apk-remote"],"defaultDeploy":"apk-local"}}'

echo "== the remote's trusted keys and the virtual repository's key"
mkdir "$WORK/keys"
if live; then
	docker run --rm "$ALPINE" tar -C /etc/apk/keys -cf - . | tar -C "$WORK/keys" -xf -
	PACKAGES="curl abuild"
else
	curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/keys/stashyard-apk-upstream.rsa.pub" "$API/apk/apk-upstream/keys/stashyard-apk-upstream.rsa.pub"
	PACKAGES=jq
	echo "== seed the upstream with jq 1.7.1-r0"
	if ! curl -fsS -o /dev/null -H "Authorization: Bearer $TOKEN" "$API/apk/apk-upstream/v3.20/main/noarch/jq-1.7.1-r0.apk" 2>/dev/null; then
		mkdir "$WORK/seed"
		# abuild from the Alpine mirror itself: it builds the stand-in.
		docker run --rm -e IDS="$HOST_IDS" -v "$WORK/seed:/out" "$ALPINE" sh -eu -c '
apk add -q abuild >/dev/null
abuild-keygen -a -n >/dev/null 2>&1
mkdir -p /tmp/build/jq && cd /tmp/build/jq
cat > APKBUILD <<EOF
pkgname=jq
pkgver=1.7.1
pkgrel=0
pkgdesc="stands in for jq in the apk client tests"
url="https://example.org"
arch="noarch"
license="MIT"
options="!check"
source=""
package() {
	mkdir -p "\$pkgdir/usr/bin"
	printf "#!/bin/sh\necho jq stand-in\n" > "\$pkgdir/usr/bin/jq"
	chmod 755 "\$pkgdir/usr/bin/jq"
}
EOF
abuild -F -q -d rootpkg >/tmp/abuild.log 2>&1 || { cat /tmp/abuild.log; exit 1; }
cp /root/packages/build/*/jq-1.7.1-r0.apk /out/
chown -R "$IDS" /out
'
		code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/seed/jq-1.7.1-r0.apk" \
			"$API/apk/apk-upstream/v3.20/main/jq.apk")
		case $code in 2*) ;; *) echo "FAIL: seed jq: HTTP $code" >&2; exit 1 ;; esac
	fi
fi
for k in "$WORK"/keys/*.pub; do
	code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$k" \
		"$API/apk/apk-remote/trusted/$(basename "$k")")
	[ "$code" = 204 ] || { echo "FAIL: store the trusted key $(basename "$k"): HTTP $code" >&2; exit 1; }
done
curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/stashyard-apk.rsa.pub" "$API/apk/apk/keys/stashyard-apk.rsa.pub"

VERSION=1.0.$(date +%s)
# apk takes credentials from the repository URL.
BASE=$(echo "$API" | sed "s|://|://admin:$TOKEN@|")

docker run --rm --network host -v "$WORK/stashyard-apk.rsa.pub:/etc/apk/keys/stashyard-apk.rsa.pub:ro" \
	-e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e BASE="$BASE" -e PACKAGES="$PACKAGES" "$ALPINE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
# Hermetic, the tools the test needs come from the Alpine mirror itself, and the remote serves the stand-in only.
[ "$PACKAGES" = jq ] && { apk add -q curl abuild >/dev/null || fail "add curl and abuild from the Alpine mirror"; }
echo "$BASE/apk/apk/v3.20/main" > /etc/apk/repositories

echo "== apk update and add through the virtual repository"
apk update >/tmp/update.log 2>&1 || { cat /tmp/update.log; fail "apk update"; }
grep -qi "warning\|untrusted" /tmp/update.log && { cat /tmp/update.log; fail "apk update warned"; }
apk add -q $PACKAGES >/dev/null || fail "add $PACKAGES"

echo "== build and upload a package"
abuild-keygen -a -n >/dev/null 2>&1 || fail "abuild-keygen"
mkdir -p /tmp/build/hello-stash && cd /tmp/build/hello-stash
build() {
	cat > APKBUILD <<EOF
pkgname=hello-stash
pkgver=$VERSION
pkgrel=0
pkgdesc="says hello from Stashyard"
url="https://example.org"
arch="noarch"
license="MIT"
depends="curl"
options="!check"
source=""
package() {
	mkdir -p "\$pkgdir/usr/bin"
	printf "#!/bin/sh\necho hello from stashyard\n# %s\n" "$1" > "\$pkgdir/usr/bin/hello-stash"
	chmod 755 "\$pkgdir/usr/bin/hello-stash"
}
EOF
	rm -rf /root/packages
	abuild -F -q -d rootpkg >/tmp/abuild.log 2>&1 || { cat /tmp/abuild.log; fail "abuild"; }
	cp /root/packages/build/*/hello-stash-$VERSION-r0.apk "$2"
}
build first /tmp/hello.apk
upload() { curl -fsS -o /dev/null -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$1" "$API/apk/apk/v3.20/main/hello-stash.apk"; }
upload /tmp/hello.apk || fail "upload"
upload /tmp/hello.apk || fail "a retried upload was refused"
build changed /tmp/changed.apk
if upload /tmp/changed.apk 2>/dev/null; then fail "re-uploading $VERSION with different content was accepted"; fi

echo "== install the uploaded package"
apk update -q >/dev/null || fail "apk update after the upload"
apk search -x hello-stash | grep -q "$VERSION" || fail "the package is not listed"
apk add -q hello-stash >/dev/null || fail "add hello-stash"
[ "$(hello-stash)" = "hello from stashyard" ] || fail "hello-stash did not run"
mkdir /tmp/dl && apk fetch -q -o /tmp/dl hello-stash >/dev/null || fail "fetch hello-stash"
cmp -s /tmp/dl/hello-stash-$VERSION-r0.apk /tmp/hello.apk || fail "the fetched package differs"
'

echo "== apk through the remote alone, with the upstream's keys"
docker run --rm --network host -v "$WORK/keys:/etc/apk/keys:ro" -e BASE="$BASE" "$ALPINE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
echo "$BASE/apk/apk-remote/v3.20/main" > /etc/apk/repositories
apk update -q >/dev/null || fail "apk update through the remote"
mkdir /tmp/dl && apk fetch -q -o /tmp/dl jq >/dev/null || fail "fetch jq"
ls /tmp/dl/jq-*.apk >/dev/null || fail "jq was not fetched"
'

echo "== delete"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/apk/apk/v3.20/main/noarch/hello-stash-$VERSION-r0.apk")
[ "$code" = 204 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
if curl -fsS -H "Authorization: Bearer $TOKEN" "$API/apk/apk-local/v3.20/main/x86_64/APKINDEX.tar.gz" | tar -xzOf - APKINDEX 2>/dev/null | grep -q "$VERSION"; then
	echo "FAIL: a deleted package is still listed" >&2
	exit 1
fi
echo "OK"
