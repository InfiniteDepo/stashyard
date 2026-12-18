#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Installs the Helm chart on a kind cluster and smoke-tests it: two replicas with the bundled PostgreSQL and
# Azurite become ready, /readyz answers through the service, and the docker CLI pushes and pulls an image and curl
# uploads and downloads a generic file, and downloading it twice from one pod is a hit in that pod's blob disk cache
# (an emptyDir, ci/kind-values.yaml). Needs docker, kind, kubectl and helm; ports 8080, 8081 and 9091 must be free.
#
#   test/k8s/smoke.sh          # creates the cluster "stashyard" unless it exists, and builds the image
set -eu

CLUSTER=${KIND_CLUSTER:-stashyard}
RELEASE=stashyard
CHART=deploy/helm/stashyard
API=http://localhost:8080
HOST=localhost:8080
TOKEN=ci-token

fail() { echo "FAIL: $*" >&2; kubectl get pods -o wide >&2 || true; kubectl logs -l app.kubernetes.io/component=server --tail=50 >&2 || true; exit 1; }

kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 120s
kubectl config use-context "kind-$CLUSTER" >/dev/null

echo "== build and load the image"
docker build -q -t stashyard:ci . >/dev/null
kind load docker-image stashyard:ci --name "$CLUSTER"

echo "== helm install"
helm upgrade --install "$RELEASE" "$CHART" -f "$CHART/ci/kind-values.yaml" --wait --timeout 5m || fail "helm install"
kubectl rollout status deployment/"$RELEASE" --timeout 2m || fail "rollout"
test "$(kubectl get deployment "$RELEASE" -o jsonpath='{.status.readyReplicas}')" = 2 || fail "not 2 ready replicas"

kubectl port-forward "svc/$RELEASE" 8080:80 >/tmp/port-forward.log 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null || true' EXIT
for _ in $(seq 30); do curl -fsS "$API/readyz" >/dev/null 2>&1 && break; sleep 1; done

echo "== /readyz"
curl -fsS "$API/readyz" | grep -q '"status":"ok"' || fail "/readyz"

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) fail "create repository: HTTP $code" ;; esac
}
repo '{"name":"images","format":"docker","kind":"local"}'
repo '{"name":"files","format":"generic","kind":"local"}'

echo "== docker push and pull"
password=$(kubectl get secret "$RELEASE" -o jsonpath='{.data.admin-password}' | base64 -d)
echo "$password" | docker login "$HOST" -u admin --password-stdin >/dev/null || fail "docker login"
ctx=$(mktemp -d)
date +%s%N > "$ctx/stamp.txt"
printf 'FROM scratch\nCOPY stamp.txt /\n' > "$ctx/Dockerfile"
docker build -q -t "$HOST/images/smoke:1" "$ctx" >/dev/null
docker push -q "$HOST/images/smoke:1" >/dev/null || fail "docker push"
docker rmi -f "$HOST/images/smoke:1" >/dev/null
docker pull -q "$HOST/images/smoke:1" >/dev/null || fail "docker pull"
docker rmi -f "$HOST/images/smoke:1" >/dev/null
docker logout "$HOST" >/dev/null

echo "== generic upload and download"
curl -fsS -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$ctx/stamp.txt" "$API/generic/files/smoke/stamp.txt" >/dev/null ||
	fail "upload"
curl -fsS -H "Authorization: Bearer $TOKEN" "$API/generic/files/smoke/stamp.txt" | cmp -s - "$ctx/stamp.txt" || fail "download differs"

echo "== blob disk cache: a second download from one pod is a hit"
pod=$(kubectl get pods -l app.kubernetes.io/component=server -o jsonpath='{.items[0].metadata.name}')
kubectl port-forward "pod/$pod" 8081:8080 9091:9090 >/tmp/port-forward-pod.log 2>&1 &
pfpod=$!
trap 'kill $pf $pfpod 2>/dev/null || true' EXIT
for _ in $(seq 30); do curl -fsS http://localhost:9091/metrics >/dev/null 2>&1 && break; sleep 1; done
metric() { # the value of a metric line of the pod, 0 if it has none yet
	curl -fsS http://localhost:9091/metrics | awk -v m="$1" '$1 == m {print $2; found = 1} END {if (!found) print 0}'
}
hit='stashyard_blob_cache_requests_total{result="hit"}'
before=$(metric "$hit")
for _ in 1 2; do
	curl -fsS -H "Authorization: Bearer $TOKEN" http://localhost:8081/generic/files/smoke/stamp.txt | cmp -s - "$ctx/stamp.txt" ||
		fail "download from $pod differs"
done
after=$(metric "$hit")
echo "cache hits on $pod: $before before, $after after two downloads; entries: $(metric stashyard_blob_cache_entries)"
awk -v a="$after" -v b="$before" 'BEGIN {exit !(a > b)}' || fail "no blob cache hit on $pod"
rm -rf "$ctx"
echo "kubernetes smoke test passed"
