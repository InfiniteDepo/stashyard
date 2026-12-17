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

probe() { # probe <namespace> <image> <init image or ""> -> prints the server's answer
	local init=""
	if [ -n "$3" ]; then
		init=",\"initContainers\":[{\"name\":\"init\",\"image\":\"$3\"}]"
	fi
	kubectl run probe -n "$1" --image "$2" --restart=Never --dry-run=server \
		--overrides "{\"spec\":{\"containers\":[{\"name\":\"probe\",\"image\":\"$2\"}]$init}}" 2>&1 || true
}

# The API server compiles and loads a new policy asynchronously: wait until it refuses the first probe.
for _ in $(seq 30); do
	if probe kube-system registry.example.org/hub/busybox:1 "" | grep -q "must not pull through Stashyard"; then
		break
	fi
	sleep 2
done

fail=0
judge() { # judge <what> <want: refused|admitted> <server's answer>
	local got=admitted
	if grep -q "must not pull through Stashyard" <<<"$3"; then got=refused; fi
	if [ "$got" != "$2" ]; then
		echo "FAIL: $1: got $got, want $2: $3" >&2
		fail=1
	fi
}
expect() { # expect <what> <want: refused|admitted> <namespace> <image> [init image]
	judge "$1" "$2" "$(probe "$3" "$4" "${5:-}")"
}
expect "kube-system pulling through Stashyard" refused kube-system registry.example.org/hub/busybox:1
expect "a host in another case" refused stashyard Registry.Example.ORG/hub/busybox:1
expect "an init container pulling through Stashyard" refused kube-system docker.io/library/busybox:1 \
	registry.example.org/hub/busybox:1
expect "kube-system with an external image" admitted kube-system docker.io/library/busybox:1
expect "a host that only starts with Stashyard's" admitted kube-system registry.example.org.evil.test/busybox:1
expect "an unlisted namespace" admitted default registry.example.org/hub/busybox:1

# Ephemeral containers cannot be set when a pod is created: they are added to an existing pod through the
# pods/ephemeralcontainers subresource, as kubectl debug does. Create a real pod (it need not start), then add one in a
# server-side dry run.
kubectl run probe-ephemeral -n kube-system --image docker.io/library/busybox:1 --restart=Never -- sleep 3600 >/dev/null
trap 'kubectl delete pod probe-ephemeral -n kube-system --ignore-not-found --wait=false >/dev/null; kubectl delete -f "$policy" --ignore-not-found >/dev/null' EXIT
ephemeral() { # ephemeral <image> -> prints the server's answer
	kubectl patch pod probe-ephemeral -n kube-system --subresource ephemeralcontainers --type strategic --dry-run=server \
		-p "{\"spec\":{\"ephemeralContainers\":[{\"name\":\"debug\",\"image\":\"$1\",\"stdin\":true,\"tty\":true}]}}" 2>&1 || true
}
judge "an ephemeral container pulling through Stashyard" refused "$(ephemeral registry.example.org/hub/busybox:1)"
out=$(ephemeral docker.io/library/busybox:1)
judge "an ephemeral container with an external image" admitted "$out"
if ! grep -q "patched" <<<"$out"; then # admitted must mean the server took it, not that the patch failed otherwise
	echo "FAIL: an ephemeral container with an external image: not added: $out" >&2
	fail=1
fi
exit $fail
