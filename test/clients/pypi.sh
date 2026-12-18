#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client PyPI tests against the compose stack (make compose-up): pip installing build tools, python -m build
# and twine uploading through the virtual repository (a changed re-upload refused, the same files again accepted),
# then pip and uv installing the uploaded package with a dependency (six) through the remote. The upstream is a
# local repository seeded with six 1.16.0, the build tools coming from pypi.org directly, or pypi.org for all of
# them with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/pypi.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
PYTHON=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
UV=ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"pypi-local","format":"pypi","kind":"local"}'
. "$(dirname "$0")/upstream.sh"
REMOTE=$(remote_of pypi pypi-upstream https://pypi.org)
repo "{\"name\":\"pypi-remote\",\"format\":\"pypi\",\"kind\":\"remote\",\"remote\":$REMOTE}"
# Build tools pinned by pip may have known vulnerabilities, so the repository the clients use reports them
# instead of blocking (the gate itself is covered by internal/app/pypi_test.go).
repo '{"name":"pypi","format":"pypi","kind":"virtual","virtual":{"members":["pypi-local","pypi-remote"],"defaultDeploy":"pypi-local"},"vulnerabilities":{"mode":"report-only"}}'

INDEX="http://admin:$TOKEN@${API#http://}/pypi/pypi/simple/"
UP="http://admin:$TOKEN@${API#http://}/pypi/pypi-upstream/simple/"
# The index pip installs the build tools from: through the virtual repository, or pypi.org itself when hermetic.
BOOT=$INDEX
live || BOOT=https://pypi.org/simple/
VERSION=1.0.$(date +%s)

echo "== pip, build and twine"
docker run --rm --network host -e INDEX="$INDEX" -e BOOT="$BOOT" -e UP="$UP" -e UPSTREAM="$UPSTREAM" -e API="$API" \
	-e TOKEN="$TOKEN" -e VERSION="$VERSION" "$PYTHON" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export PIP_INDEX_URL="$BOOT" PIP_TRUSTED_HOST=localhost PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
pip install -q build twine

if [ "$UPSTREAM" = hermetic ] && ! pip download -q --no-deps -d /tmp/have --index-url "$UP" six==1.16.0 2>/dev/null; then
	echo "-- seed the upstream with six 1.16.0"
	mkdir -p /tmp/six && cd /tmp/six
	printf "%s\n" "[build-system]" "requires = [\"setuptools>=61\"]" "build-backend = \"setuptools.build_meta\"" \
		"[project]" "name = \"six\"" "version = \"1.16.0\"" "[tool.setuptools]" "py-modules = [\"six\"]" > pyproject.toml
	echo "PY3 = True" > six.py
	python -m build -q -w
	twine upload --non-interactive --repository-url "$API/pypi/pypi-upstream/" -u __token__ -p "$TOKEN" dist/*
fi

mkdir -p /tmp/hello/src/hello_stash && cd /tmp/hello
printf "%s\n" "[build-system]" "requires = [\"setuptools>=61\"]" "build-backend = \"setuptools.build_meta\"" \
	"[project]" "name = \"Hello_Stash\"" "version = \"$VERSION\"" "description = \"A test package\"" \
	"requires-python = \">=3.9\"" "dependencies = [\"six==1.16.0\"]" > pyproject.toml
echo "def hello(): return \"hello\"" > src/hello_stash/__init__.py
python -m build -q
up() { twine upload --non-interactive --repository-url "$API/pypi/pypi/" -u __token__ -p "$TOKEN" "$1"/*; }
up dist
cp -r dist /tmp/first
echo "# rebuilt" >> src/hello_stash/__init__.py
rm -rf dist && python -m build -q
if up dist 2>/dev/null; then fail "re-uploading $VERSION with different content was accepted"; fi
up /tmp/first # the same files again: a retried upload succeeds

echo "-- pip install"
export PIP_INDEX_URL="$INDEX"
python -m venv /tmp/venv
/tmp/venv/bin/pip install -q --no-cache-dir "hello-stash==$VERSION"
[ "$(/tmp/venv/bin/python -c "import hello_stash, six; print(hello_stash.hello())")" = hello ] || fail "the package does not work"
# Hermetic, pip download prepares the sdist with setuptools from pypi.org (a build tool), not from the index.
NOISO=
if [ "$UPSTREAM" = hermetic ]; then /tmp/venv/bin/pip install -q --index-url "$BOOT" setuptools && NOISO=--no-build-isolation; fi
/tmp/venv/bin/pip download -q --no-cache-dir --no-deps $NOISO --no-binary :all: -d /tmp/dl "hello-stash==$VERSION"
ls /tmp/dl/hello_stash-"$VERSION".tar.gz >/dev/null || fail "sdist download"
'

echo "== uv"
docker run --rm --network host -e INDEX="$INDEX" -e VERSION="$VERSION" "$UV" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
uv venv -q /tmp/venv
VIRTUAL_ENV=/tmp/venv uv pip install -q --no-cache --index-url "$INDEX" "hello-stash==$VERSION"
[ "$(/tmp/venv/bin/python -c "import hello_stash, six; print(hello_stash.hello())")" = hello ] || fail "the package does not work"
'
echo "PyPI client tests passed"
