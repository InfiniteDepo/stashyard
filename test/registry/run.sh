#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client registry tests against the compose stack (make compose-up): the OCI distribution-spec conformance
# suite, then the docker CLI pushing and pulling through the load balancer, with the bundled Trivy scanning each
# image before its manifest is first served.
#
#   test/registry/run.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
HOST=${API#http://}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
PASSWORD=${STASHYARD_ADMIN_PASSWORD:-local-dev-password}
NETWORK=${STASHYARD_NETWORK:-stashyard_default}
CONFORMANCE=ghcr.io/opencontainers/distribution-spec/conformance:v1.1.1

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"conformance","format":"docker","kind":"local","local":{"allowOverwrite":true}}'
repo '{"name":"images","format":"docker","kind":"local"}'

echo "== OCI distribution-spec conformance"
results=$(mktemp -d)
docker run --rm --network "$NETWORK" -v "$results:/results" -w /results \
	-e OCI_ROOT_URL=http://lb -e OCI_NAMESPACE=conformance/test -e OCI_CROSSMOUNT_NAMESPACE=conformance/other \
	-e OCI_USERNAME=admin -e OCI_PASSWORD="$PASSWORD" \
	-e OCI_TEST_PULL=1 -e OCI_TEST_PUSH=1 -e OCI_TEST_CONTENT_DISCOVERY=1 -e OCI_TEST_CONTENT_MANAGEMENT=1 \
	-e OCI_HIDE_SKIPPED_WORKFLOWS=1 "$CONFORMANCE"
rm -rf "$results"

echo "== docker CLI"
echo "$PASSWORD" | docker login "$HOST" -u admin --password-stdin
push() {
	docker pull -q "$1"
	docker tag "$1" "$HOST/images/$1"
	docker push -q "$HOST/images/$1"
	docker rmi -f "$1" "$HOST/images/$1" >/dev/null
}
# busybox has no package database, so it scans clean; alpine 3.10.0 ships long-fixed critical vulnerabilities.
push busybox:1.36
push alpine:3.10.0
docker pull "$HOST/images/busybox:1.36"
docker run --rm "$HOST/images/busybox:1.36" true
if out=$(docker pull "$HOST/images/alpine:3.10.0" 2>&1); then
	echo "a vulnerable image was served: $out" >&2
	exit 1
fi
case $out in
*"blocked by the vulnerability policy"*) echo "alpine:3.10.0 blocked as expected" ;;
*) echo "unexpected pull failure: $out" >&2; exit 1 ;;
esac
docker logout "$HOST"
echo "registry tests passed"
