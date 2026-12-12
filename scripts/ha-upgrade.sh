#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Rolling-upgrade test (requirements §13 layer 7): builds stashyard:prev from an earlier commit (by default the
# target branch, origin/main) and stashyard:dev from this checkout, starts the two-node compose stack on the
# previous image, then runs TestRollingUpgrade, which replaces one node at a time with the new image under load
# and checks that no request fails. The stack (and its data) is removed first, and is left running on the new image.
#
#   scripts/ha-upgrade.sh [base ref]
set -eu

BASE=${1:-origin/main}
GO=${GO:-go}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE_FILE=$ROOT/deploy/compose/docker-compose.yml
WORK=$(mktemp -d)
trap 'git -C "$ROOT" worktree remove --force "$WORK/prev" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

echo "== stashyard:prev from $BASE ($(git -C "$ROOT" rev-parse --short "$BASE"))"
git -C "$ROOT" worktree add -q --detach "$WORK/prev" "$BASE"
docker build -q -t stashyard:prev "$WORK/prev" >/dev/null

echo "== stashyard:dev from this checkout"
docker compose -f "$COMPOSE_FILE" build -q stashyard-1

echo "== the stack on stashyard:prev, from an empty database (the previous version creates the schema)"
docker compose -f "$COMPOSE_FILE" --profile test down -v
STASHYARD_IMAGE=stashyard:prev docker compose -f "$COMPOSE_FILE" up -d --no-build --wait

echo "== upgrade one node at a time to stashyard:dev"
cd "$ROOT"
STASHYARD_HA_UPGRADE_IMAGE=stashyard:dev $GO test -tags ha -count=1 -v -run TestRollingUpgrade ./test/ha/...
