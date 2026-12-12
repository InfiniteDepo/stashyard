#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Rolling-upgrade test (requirements §13 layer 7, "rolling upgrade from the previous release"): starts the two-node
# compose stack on stashyard:prev, builds stashyard:dev from this checkout, then runs TestRollingUpgrade, which
# replaces one node at a time with the new image under load and checks that no request fails. The stack (and its
# data) is removed first, and is left running on the new image.
#
# stashyard:prev is the latest release: the newest v* tag (pre-releases such as v1.2.0-rc.1 aside), as its published
# image (STASHYARD_RELEASE_IMAGE:<tag>, checked to report that version) or, when that cannot be pulled, built from
# the tag. With no release tag yet it is built from HA_UPGRADE_FALLBACK (default origin/main; CI passes the pull
# request's base). A ref given as the argument is built instead of any of these.
#
#   scripts/ha-upgrade.sh          # from the latest release
#   scripts/ha-upgrade.sh <ref>    # from a commit, branch or tag, built from source
set -eu

GO=${GO:-go}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE_FILE=$ROOT/deploy/compose/docker-compose.yml
RELEASE_IMAGE=${STASHYARD_RELEASE_IMAGE:-ghcr.io/infinitedepo/stashyard}
WORK=$(mktemp -d)
trap 'git -C "$ROOT" worktree remove --force "$WORK/prev" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

# build_prev builds stashyard:prev from a ref.
build_prev() {
	echo "== stashyard:prev built from $1 ($(git -C "$ROOT" rev-parse --short "$1^{commit}"))"
	git -C "$ROOT" worktree add -q --detach "$WORK/prev" "$1^{commit}"
	docker build -q -t stashyard:prev "$WORK/prev" >/dev/null
}

if [ $# -gt 0 ]; then
	build_prev "$1"
else
	tag=$(git -C "$ROOT" tag -l 'v[0-9]*' --sort=-v:refname | grep -v -- - | head -n 1 || true)
	if [ -z "$tag" ]; then
		echo "no release tag: upgrading from ${HA_UPGRADE_FALLBACK:-origin/main}"
		build_prev "${HA_UPGRADE_FALLBACK:-origin/main}"
	elif docker pull -q "$RELEASE_IMAGE:$tag" >/dev/null; then
		version=$(docker run --rm "$RELEASE_IMAGE:$tag" version)
		case "$version" in
		"stashyard $tag "*) ;;
		*)
			echo "$RELEASE_IMAGE:$tag reports \"$version\", not $tag" >&2
			exit 1
			;;
		esac
		echo "== stashyard:prev is the release image $RELEASE_IMAGE:$tag ($version)"
		docker tag "$RELEASE_IMAGE:$tag" stashyard:prev
	else
		echo "$RELEASE_IMAGE:$tag cannot be pulled: building the release from its tag"
		build_prev "$tag"
	fi
fi

echo "== stashyard:dev from this checkout"
docker compose -f "$COMPOSE_FILE" build -q stashyard-1

echo "== the stack on stashyard:prev, from an empty database (the previous version creates the schema)"
docker compose -f "$COMPOSE_FILE" --profile test down -v
STASHYARD_IMAGE=stashyard:prev docker compose -f "$COMPOSE_FILE" up -d --no-build --wait

echo "== upgrade one node at a time to stashyard:dev"
cd "$ROOT"
STASHYARD_HA_UPGRADE_IMAGE=stashyard:dev $GO test -tags ha -count=1 -v -run TestRollingUpgrade ./test/ha/...
