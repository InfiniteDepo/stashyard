#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates what is generated in the provider module: the API models in internal/apimodel/models.gen.go (from
# api/openapi.yaml, with oapi-codegen) and the documentation in docs/ (from the schema and examples/, with
# tfplugindocs, which needs a terraform binary on PATH or downloads one). CI runs it and fails on a difference
# (git diff), so a change to the API spec or to a schema description comes with the regenerated files.
#
# Usage: scripts/generate.sh [client|docs]   (both without an argument)
set -euo pipefail

# Pinned; go run checks the module against the Go checksum database.
OAPI_CODEGEN_VERSION=v2.9.0

cd "$(dirname "$0")/.."
what=${1:-all}

if [ "$what" = all ] || [ "$what" = client ]; then
	out=internal/apimodel/models.gen.go
	tmp=$(mktemp)
	trap 'rm -f "$tmp"' EXIT
	(cd internal/apimodel && go run "github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@${OAPI_CODEGEN_VERSION}" \
		-config oapi-codegen.yaml -o "$tmp" ../../../../api/openapi.yaml)
	{ echo '// SPDX-License-Identifier: Apache-2.0'; echo; cat "$tmp"; } > "$out"
	gofmt -w "$out"
fi

if [ "$what" = all ] || [ "$what" = docs ]; then
	go tool tfplugindocs generate --provider-name stashyard --rendered-provider-name Stashyard
	go tool tfplugindocs validate --provider-name stashyard
fi
