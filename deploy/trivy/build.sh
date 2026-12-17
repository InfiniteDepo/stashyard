#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Builds Trivy (Apache-2.0) from a git checkout of github.com/aquasecurity/trivy, for the image (Dockerfile, stage
# trivy-source) and for CI (the "trivy" job, which builds it once per run for the jobs that build the image). One
# script, so the two cannot drift.
#
# Usage: deploy/trivy/build.sh SRC OUT
#   SRC  a checkout of the commit to build (shallow is fine: it is deepened for git describe)
#   OUT  where to write trivy and COMMIT (the commit built)
# GOOS and GOARCH choose the platform; the Go toolchain is the one on PATH (GOTOOLCHAIN=local: never a newer one
# their go.mod asks for), and must be at least Go 1.27.5.
#
# The version (trivy --version) is git describe, e.g. 0.77.0-30-gcad0835. golang.org/x/net is raised to the latest
# only if their go.mod has one older than v0.64.0 (CVE-2026-97044, CVE-2026-97047).
set -eu

src=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
export CGO_ENABLED=0 GOTOOLCHAIN=local

# At least Go 1.27.5 (CVE-2026-97044, -97047, -97048, -97049, -97053 in the standard library of older ones):
# GOTOOLCHAIN=local never fetches one, so an older Go on PATH would build a vulnerable Trivy.
min=go1.27.5
have=$(go env GOVERSION)
if [ "$(printf '%s\n%s\n' "$have" "$min" | sort -V | head -n1)" != "$min" ]; then
	echo "build.sh: $have is older than $min; put that Go or a newer one on PATH" >&2
	exit 1
fi

cd "$src"
# A shallow checkout (BuildKit's git source) has no tags; fetch every commit and tag, without trees or files.
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
	git fetch --quiet --filter=tree:0 --unshallow --tags origin
fi
# --match: BuildKit's git source adds a local tag named after the ref it checked out (main).
version=$(git describe --tags --match 'v[0-9]*' --always)

xnet=$(go list -m -f '{{.Version}}' golang.org/x/net)
if [ "$(printf '%s\nv0.64.0\n' "$xnet" | sort -V | head -n1)" != v0.64.0 ]; then
	go get golang.org/x/net@latest
	go mod tidy
fi

git rev-parse HEAD >"$out/COMMIT"
go build -trimpath -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${version#v}" \
	-o "$out/trivy" ./cmd/trivy
echo "built trivy ${version#v} ($(cat "$out/COMMIT")) for ${GOOS:-$(go env GOOS)}/${GOARCH:-$(go env GOARCH)}"
