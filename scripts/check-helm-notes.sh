#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the Helm chart's NOTES warning (docs/operations/cluster-registry.md): it is printed when image.repository's
# registry host is Stashyard's own public or ingress host, and not otherwise. Needs helm and kubectl pointing at a
# cluster: helm install --dry-run=client still asks the cluster for its version. Nothing is installed.
# Usage: scripts/check-helm-notes.sh [chart dir]
set -euo pipefail

chart=${1:-deploy/helm/stashyard}
notes() {
	helm install t "$chart" -f "$chart/ci/kind-values.yaml" --dry-run=client "$@" | sed -n '/^NOTES:/,$p'
}
fail=0
expect() { # expect <what> <want: warn|quiet> <helm args...>
	local what=$1 want=$2 out got
	shift 2
	out=$(notes "$@")
	got=quiet
	if grep -q "WARNING: image.repository" <<<"$out"; then got=warn; fi
	if [ "$got" != "$want" ]; then
		echo "FAIL: $what: got $got, want $want" >&2
		fail=1
	fi
}

expect "the default image" quiet
expect "own host by publicURL" warn \
	--set image.repository=registry.example.org/hub/infinitedepo/stashyard --set publicURL=https://registry.example.org
expect "own host by publicURL with a port, in another case" warn \
	--set image.repository=Registry.Example.org:443/hub/stashyard --set publicURL=https://registry.example.org:443
expect "own host by ingress" warn \
	--set image.repository=registry.example.org/hub/stashyard --set ingress.enabled=true \
	--set 'ingress.hosts[0].host=registry.example.org' --set 'ingress.hosts[0].paths[0]=/'
expect "another registry" quiet \
	--set image.repository=myacr.azurecr.io/infinitedepo/stashyard --set publicURL=https://registry.example.org
expect "a Docker Hub short name" quiet \
	--set image.repository=stashyard --set publicURL=https://registry.example.org
exit $fail
