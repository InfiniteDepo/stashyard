#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Waits until Stashyard's API answers through the URL the tests use (the compose stack's load balancer by default):
# GET /api/v1/system/info must return 200, which needs a node behind the load balancer and its database. Every
# client test (test/clients/*.sh, test/registry/run.sh) runs it before its first request, and the workflows run it
# after starting the stack, so a stack that reports healthy but does not yet route requests fails no test on its
# first call. Later requests are not retried.
#
#   test/clients/wait-ready.sh [URL]     URL defaults to STASHYARD_URL, then http://localhost:8080
#
# STASHYARD_READY_TIMEOUT (seconds, 60) bounds the wait; STASHYARD_BOOTSTRAP_TOKEN is the token sent.
set -eu

url=${1:-${STASHYARD_URL:-http://localhost:8080}}
token=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
timeout=${STASHYARD_READY_TIMEOUT:-60}

start=$(date +%s)
while :; do
	code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Authorization: Bearer $token" \
		"$url/api/v1/system/info") || code="curl exit $?"
	[ "$code" = 200 ] && exit 0
	if [ $(($(date +%s) - start)) -ge "$timeout" ]; then
		echo "Stashyard at $url did not answer within ${timeout}s (last: $code)" >&2
		exit 1
	fi
	sleep 1
done
