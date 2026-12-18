#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Helm tests against the compose stack (make compose-up): a chart with a dependency from a public chart
# repository (fetched through the remote by helm dependency update), packaged and uploaded through the virtual
# repository with the ChartMuseum API (a changed re-upload refused), then helm repo add, search, pull and template
# of the uploaded chart, and a delete. The upstream is a seeded local repository, or charts.jetstack.io with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/helm.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
HELM=alpine/helm:3@sha256:2dba0a1e8a094be67eeb5e816998dcf21d7ca3b717382f85a14263824bcc2cca

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"helm-local","format":"helm","kind":"local"}'
REMOTE=$(remote_of helm helm-upstream https://charts.jetstack.io)
repo "{\"name\":\"helm-remote\",\"format\":\"helm\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"helm","format":"helm","kind":"virtual","virtual":{"members":["helm-local","helm-remote"],"defaultDeploy":"helm-local"}}'

VERSION=0.1.$(date +%s)

docker run --rm --network host --entrypoint sh -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e UPSTREAM="$UPSTREAM" "$HELM" -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with cert-manager v1.16.1"
	if ! wget -q -O - --header "Authorization: Bearer $TOKEN" "$API/helm/helm-upstream/index.yaml" | grep -q "cert-manager-v1.16.1.tgz"; then
		cd /tmp && helm create cert-manager >/dev/null
		sed -i "s/^version: .*/version: v1.16.1/; s/^appVersion: .*/appVersion: v1.16.1/" cert-manager/Chart.yaml
		helm package cert-manager -d /tmp/seed >/dev/null
		wget -q -O /dev/null --header "Authorization: Bearer $TOKEN" --header "Content-Type: application/gzip" \
			--post-file /tmp/seed/cert-manager-v1.16.1.tgz "$API/helm/helm-upstream/api/charts" || fail "seed cert-manager"
	fi
fi
helm repo add stash "$API/helm/helm" --username admin --password "$TOKEN" >/dev/null

echo "== helm dependency update through the remote"
cd /tmp && helm create hello-stash >/dev/null && cd hello-stash
sed -i "s/^version: .*/version: $VERSION/" Chart.yaml
cat >> Chart.yaml <<EOF
dependencies:
- name: cert-manager
  version: v1.16.1
  repository: "@stash"
  condition: certManager.enabled
EOF
helm dependency update . >/dev/null
[ -f charts/cert-manager-v1.16.1.tgz ] || fail "the dependency was not fetched"

echo "== upload"
helm package . -d /tmp/out >/dev/null
CHART=/tmp/out/hello-stash-$VERSION.tgz
upload() { wget -q -O /dev/null --header "Authorization: Bearer $TOKEN" --header "Content-Type: application/gzip" --post-file "$1" "$API/helm/helm/api/charts"; }
upload "$CHART" || fail "upload"
cp "$CHART" /tmp/first.tgz
echo "# changed" >> values.yaml
helm package . -d /tmp/out >/dev/null
if upload "$CHART" 2>/dev/null; then fail "re-uploading $VERSION with different content was accepted"; fi
upload /tmp/first.tgz || fail "a retried upload was refused"

echo "== helm search, pull and template"
helm repo update stash >/dev/null
helm search repo stash/hello-stash --version "$VERSION" | grep -q "$VERSION" || fail "search"
helm show chart stash/cert-manager --version v1.16.1 | grep -q "name: cert-manager" || fail "the remote chart is not listed"
cd /tmp && helm pull stash/hello-stash --version "$VERSION"
cmp -s "hello-stash-$VERSION.tgz" /tmp/first.tgz || fail "the pulled chart differs"
helm template demo "hello-stash-$VERSION.tgz" | grep -q "kind: Deployment" || fail "template"
'

echo "== delete"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/helm/helm/api/charts/hello-stash/$VERSION")
[ "$code" = 200 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
if curl -fsS -H "Authorization: Bearer $TOKEN" "$API/helm/helm/index.yaml" | grep -q "hello-stash-$VERSION.tgz"; then
	echo "FAIL: a deleted version is still listed" >&2
	exit 1
fi
echo "OK"
