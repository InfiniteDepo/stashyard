#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client podman tests against the compose stack (make compose-up): podman (in a container, with vfs storage)
# logging in, pushing an image to a local repository, pulling it back through a virtual repository, pulling an
# image through a remote repository, and a pull refused without credentials. The remote's upstream is a seeded local
# repository of the stack, or Docker Hub with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/podman.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
HOST=${API#http://}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
PASSWORD=${STASHYARD_ADMIN_PASSWORD:-local-dev-password}
PODMAN=quay.io/podman/stable:v5@sha256:f7a17ef911a2b9b866ada8a9426a07e29a6e4f8109ef8c0e0b7010c2541b4e49
BUSYBOX=busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"podman-local","format":"docker","kind":"local"}'
REMOTE=$(remote_of docker podman-upstream https://docker.io "")
repo "{\"name\":\"podman-remote\",\"format\":\"docker\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"podman","format":"docker","kind":"virtual","virtual":{"members":["podman-local","podman-remote"]}}'
# The image pulled through the remote, by its path upstream.
if live; then UPIMG=busybox:1.36; else UPIMG=podman-upstream/busybox:1.36; fi # image-pin: tag, pulled through Stashyard

# Seeded with the host's docker, so the image comes through the Docker Hub mirror CI configures for it.
if ! live; then
	echo "== seed the upstream with busybox:1.36"
	docker pull -q "$BUSYBOX" >/dev/null
	echo "$PASSWORD" | docker login "$HOST" -u admin --password-stdin >/dev/null
	docker tag "$BUSYBOX" "$HOST/podman-upstream/busybox:1.36"
	docker push -q "$HOST/podman-upstream/busybox:1.36" >/dev/null
	docker rmi -f "$HOST/podman-upstream/busybox:1.36" >/dev/null
	docker logout "$HOST" >/dev/null
fi

# podman runs rootless-style storage (vfs) in a privileged container; it only pushes and pulls, never runs images.
# On the host network, so the token service's address (the public URL) is reachable.
docker run --rm --privileged --network host -e HOST="$HOST" -e PASSWORD="$PASSWORD" -e UPIMG="$UPIMG" \
	-e TAG="$(date +%s)" "$PODMAN" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
p() { podman --storage-driver vfs "$@"; }
reg="--tls-verify=false"

echo "== podman login"
echo "$PASSWORD" | p login $reg -u admin --password-stdin "$HOST"

echo "== podman build and push"
mkdir -p /tmp/ctx && cd /tmp/ctx
date +%s%N > stamp.txt
printf "FROM scratch\nCOPY stamp.txt /\n" > Containerfile
p build -q -t "$HOST/podman-local/hello:$TAG" . >/dev/null
p push -q $reg --digestfile /tmp/digest "$HOST/podman-local/hello:$TAG"
id=$(cat /tmp/digest)
p rmi -f "$HOST/podman-local/hello:$TAG" >/dev/null

echo "== podman pull through the virtual repository (local image) and the remote"
p pull -q $reg "$HOST/podman/hello:$TAG" >/dev/null
[ "$(p image inspect --format "{{.Digest}}" "$HOST/podman/hello:$TAG")" = "$id" ] || fail "pulled another image than pushed"
p pull -q $reg "$HOST/podman-remote/$UPIMG" >/dev/null || fail "pull through the remote"
p pull -q $reg "$HOST/podman/$UPIMG" >/dev/null || fail "pull of the remote image through the virtual repository"
p logout "$HOST"

echo "== no credentials, no pull"
p rmi -af >/dev/null
if p pull -q $reg "$HOST/podman-local/hello:$TAG" >/dev/null 2>&1; then fail "an anonymous pull from a private repository worked"; fi
'
echo "podman client tests passed"
