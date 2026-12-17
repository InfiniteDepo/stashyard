#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks deploy/examples/no-self-pull-policy.yaml (docs/operations/cluster-registry.md) against a live cluster (CI's
# kind cluster): the API server accepts it, refuses a pod in a listed namespace whose container or init container
# pulls through Stashyard's hostname, and admits pods with external images or in unlisted namespaces. Pods are only
# dry-run, so nothing is scheduled. Needs kubectl pointing at a throwaway cluster (Kubernetes 1.30 or later).
set -euo pipefail

policy=${1:-deploy/examples/no-self-pull-policy.yaml}
kubectl create namespace stashyard --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f "$policy"
trap 'kubectl delete -f "$policy" --ignore-not-found >/dev/null' EXIT

probe() { # probe <namespace> <image> <init image or ""> [ephemeral image] -> prints the server's answer
	local init="" eph=""
	if [ -n "$3" ]; then
		init=",\"initContainers\":[{\"name\":\"init\",\"image\":\"$3\"}]"
	fi
	if [ -n "${4:-}" ]; then
		eph=",\"ephemeralContainers\":[{\"name\":\"debug\",\"image\":\"$4\"}]"
	fi
	kubectl run probe -n "$1" --image "$2" --restart=Never --dry-run=server \
		--overrides "{\"spec\":{\"containers\":[{\"name\":\"probe\",\"image\":\"$2\"}]$init$eph}}" 2>&1 || true
}

# The API server compiles and loads a new policy asynchronously: wait until it refuses the first probe.
for _ in $(seq 30); do
	if probe kube-system registry.example.org/hub/busybox:1 "" | grep -q "must not pull through Stashyard"; then
		break
	fi
	sleep 2
done

fail=0
expect() { # expect <what> <want: refused|admitted> <namespace> <image> [init image] [ephemeral image]
	local out got
	out=$(probe "$3" "$4" "${5:-}" "${6:-}")
	got=admitted
	if grep -q "must not pull through Stashyard" <<<"$out"; then got=refused; fi
	if [ "$got" != "$2" ]; then
		echo "FAIL: $1: got $got, want $2: $out" >&2
		fail=1
	fi
}
expect "kube-system pulling through Stashyard" refused kube-system registry.example.org/hub/busybox:1
expect "a host in another case" refused stashyard Registry.Example.ORG/hub/busybox:1
expect "an init container pulling through Stashyard" refused kube-system docker.io/library/busybox:1 \
	registry.example.org/hub/busybox:1
expect "kube-system with an external image" admitted kube-system docker.io/library/busybox:1
expect "an ephemeral container pulling through Stashyard" refused kube-system docker.io/library/busybox:1 "" \
	registry.example.org/hub/busybox:1
expect "a host that only starts with Stashyard's" admitted kube-system registry.example.org.evil.test/busybox:1
expect "an unlisted namespace" admitted default registry.example.org/hub/busybox:1
exit $fail
