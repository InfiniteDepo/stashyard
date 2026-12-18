#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client ORAS tests against the compose stack (make compose-up): oras pushing an OCI artifact (two files with
# an artifact type) to a local repository, attaching a signature-like referrer and discovering it, pulling the files
# back through a virtual repository, then copying an image from a remote repository into the local one. The
# remote's upstream is a seeded local repository of the stack, or ghcr.io with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh).
#
#   test/clients/oras.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
HOST=${API#http://}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
PASSWORD=${STASHYARD_ADMIN_PASSWORD:-local-dev-password}
ORAS=ghcr.io/oras-project/oras:v1.3.6@sha256:9cfb578be975b762fd898b9d004243d8003aeb807a3e15b2ed212cdd1326c9eb
BUSYBOX=busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"oras-local","format":"docker","kind":"local"}'
REMOTE=$(remote_of docker oras-upstream https://ghcr.io "")
repo "{\"name\":\"oras-remote\",\"format\":\"docker\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"oras","format":"docker","kind":"virtual","virtual":{"members":["oras-local","oras-remote"]}}'
if live; then UPIMG=containerd/busybox:1.36; else UPIMG=oras-upstream/containerd/busybox:1.36; fi # image-pin: tag, pulled through Stashyard

if ! live; then
	echo "== seed the upstream with containerd/busybox:1.36"
	docker pull -q "$BUSYBOX" >/dev/null
	echo "$PASSWORD" | docker login "$HOST" -u admin --password-stdin >/dev/null
	docker tag "$BUSYBOX" "$HOST/oras-upstream/containerd/busybox:1.36"
	docker push -q "$HOST/oras-upstream/containerd/busybox:1.36" >/dev/null
	docker rmi -f "$HOST/oras-upstream/containerd/busybox:1.36" >/dev/null
	docker logout "$HOST" >/dev/null
fi

# On the host network, so the token service's address (the public URL) is reachable.
docker run --rm --network host --entrypoint sh -e HOST="$HOST" -e PASSWORD="$PASSWORD" -e UPIMG="$UPIMG" \
	-e TAG="$(date +%s)" "$ORAS" -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
o() { oras "$@" --plain-http; }
cd /tmp

echo "== oras login"
echo "$PASSWORD" | oras login --plain-http -u admin --password-stdin "$HOST"

echo "== oras push"
echo "model weights $TAG" > model.bin
echo "{\"name\":\"model\",\"tag\":\"$TAG\"}" > config.json
o push "$HOST/oras-local/models/demo:$TAG" --artifact-type application/vnd.example.model.v1 \
	model.bin:application/octet-stream config.json:application/json >/dev/null
o manifest fetch "$HOST/oras-local/models/demo:$TAG" | grep -q "application/vnd.example.model.v1" || fail "artifact type missing"

echo "== oras attach and discover (referrers)"
echo "signature of $TAG" > sig.txt
o attach "$HOST/oras-local/models/demo:$TAG" --artifact-type application/vnd.example.signature.v1 sig.txt:text/plain >/dev/null
o discover --format json "$HOST/oras-local/models/demo:$TAG" | grep -q "application/vnd.example.signature.v1" || fail "referrer not discovered"

echo "== oras pull through the virtual repository"
mkdir out && cd out
o pull "$HOST/oras/models/demo:$TAG" >/dev/null
cmp model.bin ../model.bin && cmp config.json ../config.json || fail "pulled files differ"
cd ..

echo "== oras copy from the remote repository into the local one"
o manifest fetch "$HOST/oras-remote/$UPIMG" >/dev/null || fail "manifest through the remote"
oras cp --from-plain-http --to-plain-http "$HOST/oras-remote/$UPIMG" "$HOST/oras-local/copied/busybox:$TAG" >/dev/null || fail "copy from the remote"
o manifest fetch "$HOST/oras/copied/busybox:$TAG" >/dev/null || fail "the copy is not served"
oras logout "$HOST"
'
echo "ORAS client tests passed"
