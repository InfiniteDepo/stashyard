#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the Helm chart's hardening options: the bundled PostgreSQL, Azurite and MinIO pods get no service account
# token, and networkPolicy.enabled renders NetworkPolicies that open the http port to all, the metrics port to
# networkPolicy.metricsFrom only (not at all when it is empty), and the bundled services to the Stashyard pods only.
# Off by default. Needs helm. Usage: scripts/check-helm-hardening.sh [chart dir]
set -euo pipefail

chart=${1:-deploy/helm/stashyard}
values=$chart/ci/kind-values.yaml
fail=0
expect() { # expect <what> <rendered> <fixed string> <count>
	local n
	n=$(grep -cF -- "$3" <<<"$2" || true)
	if [ "$n" != "$4" ]; then
		echo "FAIL: $1: \"$3\" appears $n times, want $4" >&2
		fail=1
	fi
}

for t in postgresql azurite; do
	out=$(helm template t "$chart" -f "$values" --show-only "templates/$t.yaml")
	expect "$t has no service account token" "$out" "automountServiceAccountToken: false" 1
done
out=$(helm template t "$chart" -f "$chart/ci/kind-minio-values.yaml" --set networkPolicy.enabled=false --show-only templates/minio.yaml)
expect "minio has no service account token" "$out" "automountServiceAccountToken: false" 1

# Off by default.
if err=$(helm template t "$chart" -f "$values" --show-only templates/networkpolicy.yaml 2>&1); then
	echo "FAIL: NetworkPolicies render although networkPolicy.enabled is false" >&2
	fail=1
elif ! grep -q 'could not find template' <<<"$err"; then
	echo "FAIL: helm template failed for another reason: $err" >&2
	fail=1
fi

# On, with no metricsFrom: http only; PostgreSQL and Azurite from the server pods.
out=$(helm template t "$chart" -f "$values" --set networkPolicy.enabled=true --show-only templates/networkpolicy.yaml)
expect "a policy per selected component" "$out" "kind: NetworkPolicy" 3
expect "http open to all" "$out" "- port: http" 1
expect "no metrics rule without metricsFrom" "$out" "port: metrics" 0
expect "postgresql port" "$out" "- port: 5432" 1
expect "azurite port" "$out" "- port: 10000" 1
expect "minio not bundled" "$out" "component: minio" 0
expect "bundled services only from the server pods" "$out" "- podSelector:" 2
expect "only ingress is restricted" "$out" "policyTypes: [Ingress]" 3

# metricsFrom limits the metrics port to its peers.
out=$(helm template t "$chart" -f "$values" --set networkPolicy.enabled=true \
	--set-json 'networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]' \
	--show-only templates/networkpolicy.yaml)
expect "metrics rule" "$out" "- port: metrics" 1
expect "metrics only from metricsFrom" "$out" "kubernetes.io/metadata.name: monitoring" 1

# Metrics on the http port (metrics.port 0): no metrics rule.
out=$(helm template t "$chart" -f "$values" --set networkPolicy.enabled=true --set metrics.port=0 \
	--set-json 'networkPolicy.metricsFrom=[{"podSelector":{}}]' --show-only templates/networkpolicy.yaml)
expect "no metrics rule with metrics on the http port" "$out" "port: metrics" 0

# MinIO in place of Azurite.
out=$(helm template t "$chart" -f "$chart/ci/kind-minio-values.yaml" --set networkPolicy.enabled=true \
	--show-only templates/networkpolicy.yaml)
expect "minio port" "$out" "- port: 9000" 1
expect "azurite not bundled" "$out" "component: azurite" 0

if [ "$fail" = 1 ]; then
	exit 1
fi
echo "helm hardening: ok"
