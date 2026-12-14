#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs the provider's acceptance tests (TF_ACC=1) against a fresh compose stack (test/docker-compose.yml), then
# removes the stack with its volumes, also when the tests fail.
#
#   scripts/acc.sh              start the stack, run the tests, remove the stack
#   scripts/acc.sh up | down    only start or only remove it (to run go test yourself)
#
# Environment:
#   STASHYARD_TF_PROJECT  compose project name (default stashyard-tfacc)
#   STASHYARD_TF_PORT     host port of the node (default 18480)
#   TF_ACC_TERRAFORM_PATH the terraform or tofu binary (default: terraform on PATH); for OpenTofu also set
#                         TF_ACC_PROVIDER_HOST=registry.opentofu.org
#   GO_TEST_FLAGS         extra go test flags, such as -run TestAccRepository
set -euo pipefail

cd "$(dirname "$0")/.."
project=${STASHYARD_TF_PROJECT:-stashyard-tfacc}
export STASHYARD_TF_PORT=${STASHYARD_TF_PORT:-18480}
compose=(docker compose -p "$project" -f test/docker-compose.yml)

up() { "${compose[@]}" up -d --build --wait; }
down() { "${compose[@]}" down -v --remove-orphans; }

case ${1:-all} in
up) up ;;
down) down ;;
all)
	trap down EXIT
	up || { "${compose[@]}" logs --no-color; exit 1; }
	export TF_ACC=1
	export STASHYARD_URL=${STASHYARD_URL:-http://127.0.0.1:${STASHYARD_TF_PORT}}
	export STASHYARD_USERNAME=admin STASHYARD_PASSWORD=local-dev-password
	export STASHYARD_TEST_BOOTSTRAP_TOKEN=local-dev-token
	# shellcheck disable=SC2086 # GO_TEST_FLAGS is a list of flags
	go test -count=1 -timeout 30m -v ${GO_TEST_FLAGS:-} ./internal/provider/ || { "${compose[@]}" logs --no-color stashyard | tail -n 200; exit 1; }
	;;
*)
	echo "usage: $0 [up|down]" >&2
	exit 2
	;;
esac
