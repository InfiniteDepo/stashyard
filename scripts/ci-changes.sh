#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Says which CI jobs a change needs, from the paths it changes (one per line on standard input), as GitHub Actions
# outputs on standard output:
#
#   code=true|false    false when every path is documentation only: then the code jobs (build, lint, unit,
#                      integration, HA, perf, client and image jobs) are skipped, and the docs jobs still run.
#   remote=true|false  true when a path is code the live upstream tests exercise (the "Live upstreams" job).
#
# Documentation only: docs/**, any *.md, mkdocs.yml, and docs/llms.txt and docs/llms-full.txt, except the pages Go
# tests read (docs/cli.md: TestCLIReference; docs/observability.md: the metrics tables' tests), which are code.
#
# Remote code, what the live tests (test/live) exercise against the real registries:
#   internal/remote/                  fetching from upstreams: single-flight, retries, rate limits, caching
#   internal/formats/**/*.go          each format's handler, which serves its remotes and proxies and rewrites
#                                     their metadata (not its _test.go files)
#   internal/artifactory/             the Artifactory-compatible API, which the Gradle and Maven plugin tests use
#   internal/vuln/                    the advisory feeds, fetched from their real sources, for the vulnerable checks
#   test/live/                        the live tests and the recording proxy
#   deploy/compose/, Dockerfile       the stack the job starts
#   .github/workflows/ci.yml          the job itself
#   go.mod, go.sum                    the dependencies, the HTTP clients among them
#
# Usage: git diff --name-only BASE HEAD | scripts/ci-changes.sh >> "$GITHUB_OUTPUT"
set -euo pipefail

docs='^(docs/.*|.*\.md|mkdocs\.yml)$'
docs_code='^docs/(cli|observability)\.md$'
remote='^(internal/remote/.*|internal/formats/.*\.go|internal/artifactory/.*|internal/vuln/.*|test/live/.*|deploy/compose/.*|Dockerfile|\.github/workflows/ci\.yml|go\.(mod|sum))$'

code=false
live=false
while IFS= read -r path; do
	[ -n "$path" ] || continue
	if [[ $path =~ $docs ]] && ! [[ $path =~ $docs_code ]]; then
		continue # documentation only, also under a remote path (test/live/README.md)
	fi
	code=true
	if [[ $path =~ $remote ]] && ! [[ $path =~ ^internal/formats/.*_test\.go$ ]]; then
		live=true
	fi
done
echo "code=$code"
echo "remote=$live"
