#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Two-site replication HA tests (docs/replication.md): runs test/ha/twosite_test.go against the stack in
# test/ha/twosite, two Stashyard sites with their own databases, storage and secrets keys.
#
#   1. Every node on stashyard-twosite:dev, built from this checkout: backfill and live replication, the p99
#      replication lag of 100 uploads, a forced promotion after the home dies and the old home's demotion with its
#      divergence listed, a network partition between the sites, and a feed retention overrun that makes the
#      replica resync.
#   2. A mixed-version rolling upgrade: site A starts on stashyard-twosite:prev, an earlier build that replicates but
#      has no fence, and its nodes are replaced with stashyard-twosite:dev one at a time while site B replicates.
#
# stashyard-twosite:prev is built from the ref given as the argument or in HA_TWOSITE_PREV; by default from the
# parent of the commit that introduced the replication fence (the "replication-fence" node feature). It must
# replicate (the "replica" node feature) and must not have the fence. The stack is removed, with its data, before
# each phase and on exit, whatever the outcome.
#
#   scripts/ha-twosite.sh          # both phases
#   scripts/ha-twosite.sh <ref>    # upgrading from <ref>
#   HA_TWOSITE_PHASES=1 scripts/ha-twosite.sh
set -eu

GO=${GO:-go}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROJECT=${STASHYARD_TWOSITE_COMPOSE_PROJECT:-stashyard-twosite}
COMPOSE_FILE=$ROOT/test/ha/twosite/docker-compose.twosite.yml
DEV=stashyard-twosite:dev
PREV=stashyard-twosite:prev
PHASES=${HA_TWOSITE_PHASES:-1 2}
WORK=$(mktemp -d)

compose() { docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }

cleanup() {
	status=$?
	if [ "$status" -ne 0 ]; then
		echo "== failed ($status): the stack's logs"
		compose logs --no-color --tail=300 || true
	fi
	compose down -v --remove-orphans >/dev/null 2>&1 || true
	git -C "$ROOT" worktree remove --force "$WORK/prev" >/dev/null 2>&1 || true
	rm -rf "$WORK"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# run_tests runs the two-site tests matching $1 with the environment given after it.
run_tests() {
	pattern=$1
	shift
	(cd "$ROOT" && env "$@" "$GO" test -tags ha,twosite -count=1 -v -timeout 25m -run "$pattern" ./test/ha/...)
}

echo "== $DEV from this checkout"
# TRIVY_BINARY=context: Trivy built beforehand in .trivy/ (CI, Dockerfile).
docker build -q --build-arg VERSION=dev-twosite --build-arg COMMIT="$(git -C "$ROOT" rev-parse --short HEAD)" \
	--build-arg TRIVY_BINARY="${TRIVY_BINARY:-source}" -t "$DEV" "$ROOT" >/dev/null

for phase in $PHASES; do
	case $phase in
	1)
		echo "== phase 1: both sites on $DEV"
		compose down -v --remove-orphans >/dev/null 2>&1 || true
		STASHYARD_TWOSITE_IMAGE=$DEV compose up -d --no-build --wait
		run_tests 'TestTwoSite(BackfillLive|ReplicationLag|Promotion|Partition|RetentionOverrun)$' STASHYARD_TWOSITE_IMAGE="$DEV"
		;;
	2)
		prev=${1:-${HA_TWOSITE_PREV:-}}
		if [ -z "$prev" ]; then
			fence=$(git -C "$ROOT" log --reverse --format=%H -S'"replication-fence"' -- internal/system/system.go | head -n 1)
			if [ -z "$fence" ]; then
				echo "no commit introduced the replication fence in this history: nothing to upgrade from" >&2
				exit 1
			fi
			prev=$fence^1
		fi
		sha=$(git -C "$ROOT" rev-parse --short "$prev^{commit}")
		if ! git -C "$ROOT" show "$sha:internal/system/system.go" 2>/dev/null | grep -q '"replica"'; then
			echo "$prev ($sha) has no replica repositories: it cannot be the home of a replicated repository" >&2
			exit 1
		fi
		if git -C "$ROOT" show "$sha:internal/system/system.go" | grep -q '"replication-fence"'; then
			echo "$prev ($sha) already has the replication fence: the mixed-version refusal cannot be shown" >&2
			exit 1
		fi
		echo "== $PREV built from $prev ($sha)"
		git -C "$ROOT" worktree add -q --detach "$WORK/prev" "$sha"
		docker build -q --build-arg VERSION=prev-twosite --build-arg COMMIT="$sha" -t "$PREV" "$WORK/prev" >/dev/null

		echo "== phase 2: site A on $PREV, site B on $DEV; site A's nodes upgraded one at a time"
		compose down -v --remove-orphans >/dev/null 2>&1 || true
		STASHYARD_TWOSITE_IMAGE_A1=$PREV STASHYARD_TWOSITE_IMAGE_A2=$PREV STASHYARD_TWOSITE_IMAGE_B1=$DEV \
			compose up -d --no-build --wait
		run_tests 'TestTwoSiteRollingUpgrade$' STASHYARD_TWOSITE_IMAGE="$DEV" STASHYARD_TWOSITE_PREV_IMAGE="$PREV"
		;;
	*)
		echo "unknown phase $phase (HA_TWOSITE_PHASES is a list of 1 and 2)" >&2
		exit 2
		;;
	esac
done
echo "== two-site HA tests passed"
