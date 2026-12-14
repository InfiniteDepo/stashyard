#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks that a released Helm chart pulls an image the release publishes (docs/releasing.md). The release packages
# the chart with version and appVersion set to the release's version (helm package --version V --app-version V, a
# before hook in .goreleaser.yaml), and the chart's default image tag is its appVersion, verbatim. So this packages
# the chart the same way, renders it, and checks the image reference of the server and of the helm test pod, then
# that .goreleaser.yaml still runs that helm package and publishes the image under the plain "{{ .Version }}" tag.
# Needs helm. Usage: scripts/check-helm-release.sh [version] [chart dir]
set -euo pipefail

version=${1:-2026.12.0}
chart=${2:-deploy/helm/stashyard}
repo=ghcr.io/infinitedepo/stashyard
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail=0
expect() { # expect <what> <rendered> <fixed string> <count>
	local n
	n=$(grep -cF -- "$3" <<<"$2" || true)
	if [ "$n" != "$4" ]; then
		echo "FAIL: $1: \"$3\" appears $n times, want $4" >&2
		fail=1
	fi
}

helm package "$chart" --version "$version" --app-version "$version" --destination "$tmp" >/dev/null
pkg="$tmp/stashyard-$version.tgz"
meta=$(tar -xzOf "$pkg" stashyard/Chart.yaml)
expect "packaged chart version" "$meta" "version: $version" 1
expect "packaged chart appVersion" "$meta" "appVersion: $version" 1

out=$(helm template t "$pkg" -f "$chart/ci/kind-values.yaml" --set image.repository="$repo" --set image.tag= \
	--show-only templates/deployment.yaml --show-only templates/tests/readyz.yaml)
expect "default image is the appVersion tag" "$out" "image: \"$repo:$version\"" 2
expect "version label" "$out" "app.kubernetes.io/version: \"$version\"" 2
out=$(helm template t "$pkg" -f "$chart/ci/kind-values.yaml" --set image.tag=v1.2.3-example --show-only templates/deployment.yaml)
expect "image.tag overrides the default" "$out" ":v1.2.3-example\"" 1

cfg=.goreleaser.yaml
expect "$cfg packages the chart at the release version" "$(cat "$cfg")" \
	"helm package $chart --version {{ .Version }} --app-version {{ .Version }}" 1
expect "$cfg publishes the image under the plain version tag" "$(cat "$cfg")" '- "{{ .Version }}"' 1

if [ "$fail" = 1 ]; then
	exit 1
fi
echo "helm release image: ok"
