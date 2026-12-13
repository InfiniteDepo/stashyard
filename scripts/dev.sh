#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# make dev: the backend and the portal with hot reload (requirements §14). Builds and runs a node (bin/stashyard-dev
# serve, configured like make run: STASHYARD_* environment variables or a config file), rebuilds it when a Go file,
# go.mod, go.sum or an embedded file (such as a migration) changes, and restarts it once the build succeeds; a
# failed build keeps the running node and prints the errors. The Vite dev server on :5173 hot-reloads the portal
# and proxies the API to the node.
#
#   scripts/dev.sh                     # node on :8080 and portal on :5173
#   STASHYARD_DEV_WEB=false scripts/dev.sh   # the node only (when the portal is not being worked on)
#
# Polls every STASHYARD_DEV_POLL seconds (default 1) with find, so it needs no file-watching tool.
set -eu

GO=${GO:-go}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT/bin/stashyard-dev
POLL=${STASHYARD_DEV_POLL:-1}
cd "$ROOT"
mkdir -p bin
STAMP=$(mktemp)
server=
web=

# changed lists the backend's source files modified since the last build: Go files other than tests, the module
# files and files embedded in the binary (internal/portal/dist is the built portal, which Vite replaces here).
changed() {
	find cmd internal go.mod go.sum -newer "$STAMP" -type f \
		! -name '*_test.go' ! -path '*/testdata/*' ! -path 'internal/portal/dist/*' ! -name '.*' -print 2>/dev/null | head -n 5
}

build() {
	touch "$STAMP"
	echo "== building bin/stashyard-dev"
	CGO_ENABLED=${CGO_ENABLED:-0} $GO build -o "$BIN.new" ./cmd/stashyard
}

stop() {
	[ -n "$server" ] || return 0
	kill "$server" 2>/dev/null || true
	wait "$server" 2>/dev/null || true
	server=
}

start() {
	mv "$BIN.new" "$BIN"
	echo "== starting the node: bin/stashyard-dev serve"
	"$BIN" serve &
	server=$!
}

cleanup() {
	trap - EXIT INT TERM
	stop
	[ -z "$web" ] || kill "$web" 2>/dev/null || true
	rm -f "$STAMP" "$BIN.new"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "${STASHYARD_DEV_WEB:-true}" != false ]; then
	# Vite itself (what npm run dev runs), not npm: killing npm would leave Vite running on :5173.
	(cd web && exec ./node_modules/.bin/vite) &
	web=$!
fi

if build; then start; else echo "== build failed: fix the errors above and save" >&2; fi
while :; do
	sleep "$POLL"
	if [ -n "$web" ] && ! kill -0 "$web" 2>/dev/null; then
		echo "the Vite dev server exited" >&2
		exit 1
	fi
	if [ -n "$server" ] && ! kill -0 "$server" 2>/dev/null; then
		status=0
		wait "$server" || status=$?
		server=
		echo "== the node exited (status $status): it starts again on the next change" >&2
	fi
	files=$(changed)
	[ -n "$files" ] || continue
	echo "== changed: $(echo "$files" | tr '\n' ' ')"
	if build; then
		stop
		start
	else
		echo "== build failed: the running node is unchanged" >&2
	fi
done
