#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Says which CI jobs a change needs, from the paths it changes, as GitHub Actions outputs on standard output:
#
#   code=true|false    false when every path is documentation only: then the code jobs (build, lint, unit,
#                      integration, HA, perf, client and image jobs) are skipped, and the docs jobs still run.
#   remote=true|false  true when a path is code the live upstream tests exercise (the "Live upstreams" job).
#   portal=true|false  true when a path is portal or API code (the "Portal performance" job, its budget).
#
# A change that lists no path at all is taken as one that needs everything (all true): an empty list
# is more likely a diff that went wrong than a pull request that changes nothing.
#
# Documentation only: docs/**, any *.md, mkdocs.yml, and docs/llms.txt and docs/llms-full.txt, except:
#   docs/cli.md, docs/observability.md  Go tests read them (TestCLIReference, the metrics tables' tests)
#   terraform/**                        the provider's docs and README are generated, and its job checks them
#
# Remote code, what the live tests (test/live) exercise against the real registries:
#   internal/remote/                  fetching from upstreams: single-flight, retries, rate limits, caching
#   internal/formats/**/*.go          each format's handler, which serves its remotes and proxies and rewrites
#                                     their metadata (not its _test.go files)
#   internal/format/                  what every format's handler is built on (services, routing, remote wiring)
#   internal/httpx/                   the HTTP helpers the handlers and the upstream clients share
#   internal/app/app.go               how the node wires remotes, formats and the Artifactory API together
#   internal/config/                  the settings the live stack runs with (remote timeouts, rate-limit waits)
#   internal/artifactory/             the Artifactory-compatible API, which the Gradle and Maven plugin tests use
#   internal/vuln/                    the advisory feeds, fetched from their real sources, for the vulnerable checks
#   test/live/                        the live tests and the recording proxy
#   deploy/compose/, Dockerfile       the stack the job starts
#   scripts/ci-docker-mirror.sh       how the job pulls its images
#   .github/workflows/ci.yml          the job itself
#   .github/workflows/nightly.yml     the nightly run of the same tests, with the full package list
#   go.mod, go.sum                    the dependencies, the HTTP clients among them
#
# Portal code, what the portal's performance budget measures (test/perf/portal.sh, docs/performance.md):
#   web/                              the portal itself, and its budget (web/perf/)
#   internal/portal/                  how the node serves the portal's files (caching, compression)
#   internal/api/, api/               the REST API the portal's pages call, and its OpenAPI description
#   internal/artifact/                the queries behind those pages: a folder's tree, an artifact, a search
#   internal/db/                      the schema and its migrations, the indexes those queries use
#   Makefile                          how the job builds the portal and the node (make build)
#   test/perf/portal.sh, postgres.sh and seed.sql   the budget's node, its database and its data
#   .github/workflows/ci.yml          the job itself
# The nightly run measures the portal whatever changed, so a slower query elsewhere still shows within a day.
#
# Usage:
#   scripts/ci-changes.sh BASE HEAD   the paths git diff --no-renames lists between the two commits (a rename
#                                     lists both its old and its new path)
#   scripts/ci-changes.sh < paths     one path per line
set -euo pipefail

docs='^(docs/.*|.*\.md|mkdocs\.yml)$'
docs_code='^(docs/(cli|observability)\.md|terraform/.*)$'
portal='^(web/.*|internal/portal/.*|internal/api/.*|api/.*|internal/artifact/.*|internal/db/.*|Makefile|test/perf/(portal|postgres)\.sh|test/perf/seed\.sql|\.github/workflows/ci\.yml)$'
remote='^(internal/remote/.*|internal/formats/.*\.go|internal/format/.*|internal/httpx/.*|internal/app/app\.go|internal/config/.*|internal/artifactory/.*|internal/vuln/.*|test/live/.*|deploy/compose/.*|Dockerfile|scripts/ci-docker-mirror\.sh|\.github/workflows/(ci|nightly)\.yml|go\.(mod|sum))$'

if [ $# -eq 2 ]; then
	# Failing here (an unknown commit) fails the script, and so the job: never a silent "documentation only".
	paths=$(git diff --name-only --no-renames "$1" "$2")
elif [ $# -eq 0 ]; then
	paths=$(cat)
else
	echo "usage: $0 [BASE HEAD]" >&2
	exit 2
fi

code=false
live=false
ui=false
listed=false
while IFS= read -r path; do
	[ -n "$path" ] || continue
	listed=true
	if [[ $path =~ $docs ]] && ! [[ $path =~ $docs_code ]]; then
		continue # documentation only, also under a remote path (test/live/README.md)
	fi
	code=true
	if [[ $path =~ $remote ]] && ! [[ $path =~ ^internal/formats/.*_test\.go$ ]]; then
		live=true
	fi
	if [[ $path =~ $portal ]]; then
		ui=true
	fi
done <<<"$paths"
if [ "$listed" = false ]; then
	code=true
	live=true
	ui=true
fi
echo "code=$code"
echo "remote=$live"
echo "portal=$ui"
