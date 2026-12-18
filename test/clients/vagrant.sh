#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Vagrant tests against the compose stack (make compose-up), with vagrant: two versions of a box
# published with vagrant cloud publish through a virtual repository (one twice: an unchanged upload succeeds), the
# newest and an older version added with vagrant box add through the same virtual repository, and a box from the
# upstream added through the remote alone. The upstream is a local repository seeded with generic/alpine318 4.3.12
# (a small docker provider box), or Vagrant Cloud (vagrantcloud.com) with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh).
#
#   test/clients/vagrant.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
VAGRANT_VERSION=2.4.9
# The SHA-256 of vagrant_2.4.9-1_amd64.deb, from releases.hashicorp.com's vagrant_2.4.9_SHA256SUMS.
VAGRANT_SHA256=42d830d05e6e9e647f8a5c854d9f5295e319dac74edd37d54b97b4f29cbbd70d

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"vagrant-local","format":"vagrant","kind":"local"}'
REMOTE=$(remote_of vagrant vagrant-upstream https://vagrantcloud.com)
repo "{\"name\":\"vagrant-remote\",\"format\":\"vagrant\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"vagrants","format":"vagrant","kind":"virtual","virtual":{"members":["vagrant-local","vagrant-remote"],"defaultDeploy":"vagrant-local"}}'

ORG=stash$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e ORG="$ORG" -e V="$VAGRANT_VERSION" -e SHA="$VAGRANT_SHA256" \
	-e UPSTREAM="$UPSTREAM" "$IMAGE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
apt-get update -qq >/tmp/apt.log 2>&1 && apt-get install -y -qq curl ca-certificates >>/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "apt-get"; }
curl -fsSL -o /tmp/vagrant.deb "https://releases.hashicorp.com/vagrant/$V/vagrant_$V-1_amd64.deb"
echo "$SHA  /tmp/vagrant.deb" | sha256sum -c - >/dev/null || fail "the vagrant package checksum differs"
apt-get install -y -qq /tmp/vagrant.deb >>/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "install vagrant"; }
unset HCP_CLIENT_ID HCP_CLIENT_SECRET
export VAGRANT_CHECKPOINT_DISABLE=1 VAGRANT_CLOUD_TOKEN="$TOKEN" VAGRANT_SERVER_URL="$API/vagrant/vagrants"

box() { # box <dir> <marker>: a docker provider box
	mkdir -p "$1"
	echo "{\"provider\":\"docker\"}" > "$1/metadata.json"
	echo "Vagrant.configure(\"2\") { |c| c.vm.provider(\"docker\") { |d| d.image = \"$2\" } }" > "$1/Vagrantfile"
	tar -C "$1" -czf "$1.box" metadata.json Vagrantfile
}
box /tmp/b1 one
box /tmp/b2 two

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with generic/alpine318 4.3.12"
	if ! curl -fs -H "Authorization: Bearer $TOKEN" "$API/vagrant/vagrant-upstream/api/v2/vagrant/generic/alpine318" | grep -q "\"4.3.12\""; then
		box /tmp/alpine alpine
		VAGRANT_SERVER_URL="$API/vagrant/vagrant-upstream" vagrant cloud publish generic/alpine318 4.3.12 docker /tmp/alpine.box \
			--release -a amd64 --force >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; fail "seed the upstream"; }
	fi
fi

echo "== vagrant cloud publish"
for v in 1.0.0:/tmp/b1.box 1.1.0:/tmp/b2.box 1.1.0:/tmp/b2.box; do
	vagrant cloud publish "$ORG/web" "${v%%:*}" docker "${v#*:}" --release -a amd64 --force >/tmp/publish.log 2>&1 ||
		{ cat /tmp/publish.log; fail "publish $v"; }
done

echo "== vagrant box add (the newest)"
vagrant box add "$ORG/web" --provider docker >/tmp/add.log 2>&1 || { cat /tmp/add.log; fail "box add"; }
vagrant box list | grep -q "^$ORG/web *(docker, 1.1.0" || { vagrant box list; fail "1.1.0 not added"; }
grep -rqs two "$HOME/.vagrant.d/boxes/$ORG-VAGRANTSLASH-web/1.1.0" || fail "the added box is not the published one"

echo "== vagrant box add (an older version)"
vagrant box add "$ORG/web" --provider docker --box-version 1.0.0 >/tmp/add.log 2>&1 || { cat /tmp/add.log; fail "box add 1.0.0"; }
vagrant box list | grep -q "^$ORG/web *(docker, 1.0.0" || { vagrant box list; fail "1.0.0 not added"; }

echo "== a box from the upstream through the remote alone"
VAGRANT_SERVER_URL="$API/vagrant/vagrant-remote" vagrant box add generic/alpine318 --provider docker --box-version 4.3.12 \
	--architecture amd64 >/tmp/add.log 2>&1 || { cat /tmp/add.log; fail "box add from the remote"; }
vagrant box list | grep -q "^generic/alpine318 *(docker, 4.3.12" || { vagrant box list; fail "not added from the remote"; }
echo "vagrant tests passed"
'
