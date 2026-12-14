#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tests scripts/check-image-pins.sh: images pulled by tag alone in Dockerfiles, compose files, workflows and
# Dockerfiles built from Go strings are flagged, line by line; images pinned by digest, and SQL in Go strings whose
# lines start with FROM, are not.
# Usage: scripts/check-image-pins_test.sh
set -euo pipefail

check=$(cd "$(dirname "$0")" && pwd)/check-image-pins.sh
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
digest=sha256:$(printf '%064d' 0)
fail=0

# expect file lines...: the check flags exactly these lines of the file (none: it passes).
expect() {
	local name=$1 file=$dir/$1 want got
	shift
	want=$(printf '%s\n' "$@" | sed '/^$/d')
	got=$("$check" "$file" 2>&1 | sed -n "s|^$file:\([0-9]*\):.*|\1|p" || true)
	if [ "$got" != "$want" ]; then
		echo "FAIL: $name flagged lines [$(tr "\n" " " <<<"$got")], want [$(tr "\n" " " <<<"$want")]" >&2
		"$check" "$file" >&2 || true
		fail=1
	fi
}

# SQL in Go raw strings, with lines starting with FROM: not flagged.
cat >"$dir/sql_test.go" <<'EOF'
package x

const one = `SELECT a
	FROM artifacts a`

const two = `SELECT count(*)
	FROM artifacts
	WHERE repository_id = $1`

const three = `SELECT a.path
FROM artifacts a WHERE a.id = $1`

const four = "SELECT a\n\tFROM artifacts a"
EOF
expect sql_test.go

# Dockerfiles built from Go strings: still flagged, by tag or without one; pinned ones pass.
cat >"$dir/docker_test.go" <<EOF
package x

const df1 = "FROM node:22-bookworm-slim\nRUN npm ci\n"
const df2 = \`FROM golang:1.27 AS build
RUN go build ./...
FROM alpine:3.22
COPY --from=build /out /\`
const df3 = "RUN true\nFROM ubuntu\n"
const df4 = "FROM python:3.13-slim@$digest\nRUN pip install x\n"
const pinned = \`FROM golang:1.27@$digest AS build
FROM alpine:3.22@$digest\`
const nodeImage = "node:22"
const nodePinned = "node:22@$digest"
EOF
expect docker_test.go 3 4 6 8 12

# A Dockerfile.
cat >"$dir/Dockerfile" <<EOF
# FROM commented:1 is skipped
FROM golang:1.27 AS build
FROM --platform=linux/amd64 debian:bookworm-slim
  FROM alpine:3.22 as indented
FROM alpine:3.22@$digest
FROM --platform=linux/amd64 debian:bookworm-slim@$digest AS base
FROM scratch
FROM stashyard-local:dev
EOF
expect Dockerfile 2 3 4

# A compose file.
cat >"$dir/compose.yaml" <<EOF
services:
  db:
    image: postgres:16
  cache:
    image: "valkey/valkey:8"
  pinned:
    image: postgres:16@$digest
  local:
    image: stashyard:dev
EOF
expect compose.yaml 3 5

# A workflow, with a shell step.
cat >"$dir/workflow.yml" <<EOF
jobs:
  test:
    container: golang:1.27
    services:
      postgres:
        image: postgres:16
      minio:
        image: minio/minio:latest@$digest
    steps:
      - run: docker run --rm alpine:3.22 true
      - run: docker run --rm alpine:3.22@$digest true
      - run: NODE=node:22 make portal
      - run: NODE=node:22@$digest make portal
      - run: docker pull registry.example.org/team/app:1.0 # image-pin: tag
EOF
expect workflow.yml 3 6 10 12

# Every fixture together: the check fails, naming each file's lines.
if "$check" "$dir"/* >/dev/null 2>&1; then
	echo "FAIL: the check passed the fixtures" >&2
	fail=1
fi
if ! "$check" "$dir/sql_test.go" >/dev/null; then
	echo "FAIL: the check failed on SQL alone" >&2
	fail=1
fi

if [ "$fail" = 1 ]; then
	exit 1
fi
echo "image pin check: ok"
