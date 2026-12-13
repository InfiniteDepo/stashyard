#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the Helm chart's scheduling defaults (docs/ha.md): with affinity and topologySpreadConstraints left empty,
# the server Deployment renders a soft pod anti-affinity on kubernetes.io/hostname and soft spread constraints on
# kubernetes.io/hostname and topology.kubernetes.io/zone; values that set either replace its default entirely.
# Needs helm. Usage: scripts/check-helm-defaults.sh [chart dir]
set -euo pipefail

chart=${1:-deploy/helm/stashyard}
render() {
	helm template t "$chart" -f "$chart/ci/kind-values.yaml" --show-only templates/deployment.yaml "$@"
}
fail=0
expect() { # expect <what> <rendered> <fixed string> <count>
	local n
	n=$(grep -cF -- "$3" <<<"$2" || true)
	if [ "$n" != "$4" ]; then
		echo "FAIL: $1: \"$3\" appears $n times, want $4" >&2
		fail=1
	fi
}

out=$(render)
expect "default anti-affinity" "$out" "preferredDuringSchedulingIgnoredDuringExecution:" 1
expect "default anti-affinity is soft" "$out" "requiredDuringSchedulingIgnoredDuringExecution" 0
expect "default spread by node and zone" "$out" "whenUnsatisfiable: ScheduleAnyway" 2
expect "default spread by node, anti-affinity by node" "$out" "topologyKey: kubernetes.io/hostname" 2
expect "default spread by zone" "$out" "topologyKey: topology.kubernetes.io/zone" 1
expect "default rules select the server pods" "$out" "app.kubernetes.io/component: server" 5

out=$(render --set-json 'affinity={"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"pool","operator":"In","values":["artifacts"]}]}]}}}' \
	--set-json 'topologySpreadConstraints=[{"maxSkew":2,"topologyKey":"example.org/rack","whenUnsatisfiable":"DoNotSchedule","labelSelector":{"matchLabels":{"app":"x"}}}]')
expect "affinity from values replaces the default" "$out" "podAntiAffinity" 0
expect "affinity from values is rendered" "$out" "nodeAffinity:" 1
expect "spread from values replaces the default" "$out" "topology.kubernetes.io/zone" 0
expect "spread from values is rendered" "$out" "topologyKey: example.org/rack" 1

out=$(render --set-json 'affinity={"podAntiAffinity":{}}')
expect "affinity: {podAntiAffinity: {}} turns the default off" "$out" "preferredDuringSchedulingIgnoredDuringExecution" 0

if [ "$fail" = 1 ]; then
	exit 1
fi
echo "helm scheduling defaults: ok"
