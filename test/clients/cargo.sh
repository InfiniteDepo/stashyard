#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Cargo tests against the compose stack (make compose-up): cargo publish through the virtual repository
# (a changed re-publish refused), with crates.io replaced by the virtual repository so dependencies come through the
# remote, an app depending on the published crate built and run, cargo search, and cargo yank and unyank.
#
#   test/clients/cargo.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
RUST=rust:1-slim

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"crates-local","format":"cargo","kind":"local"}'
repo '{"name":"crates-remote","format":"cargo","kind":"remote","remote":{"url":"https://index.crates.io/"}}'
# Dependencies from crates.io may have known vulnerabilities, so the repository the clients use reports them
# instead of blocking (the gate itself is covered by internal/app/cargo_test.go).
repo '{"name":"crates","format":"cargo","kind":"virtual","virtual":{"members":["crates-local","crates-remote"],"defaultDeploy":"crates-local"},"vulnerabilities":{"mode":"report-only"}}'

VERSION=0.1.$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" "$RUST" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "$CARGO_HOME"
cat > "$CARGO_HOME/config.toml" <<EOF
[registries.stash]
index = "sparse+$API/cargo/crates/index/"
[source.crates-io]
replace-with = "stash"
[registry]
global-credential-providers = ["cargo:token"]
[net]
git-fetch-with-cli = false
EOF
printf "[registries.stash]\ntoken = \"%s\"\n" "$TOKEN" > "$CARGO_HOME/credentials.toml"

echo "== cargo publish"
cd /tmp && cargo new -q --lib hello-stash && cd hello-stash
cat >> Cargo.toml <<EOF
itoa = "1"
EOF
sed -i "s/^version = .*/version = \"$VERSION\"/; s/^edition = .*/edition = \"2021\"\ndescription = \"A test crate\"\nlicense = \"Apache-2.0\"\npublish = [\"stash\"]/" Cargo.toml
printf "pub fn hello() -> String { let mut b = itoa::Buffer::new(); format!(\"hello {}\", b.format(42)) }\n" > src/lib.rs
cargo publish -q --registry stash --allow-dirty
echo "// changed" >> src/lib.rs
if cargo publish -q --registry stash --allow-dirty >/dev/null 2>&1; then fail "re-publishing $VERSION with different content was accepted"; fi

echo "== cargo build of a dependent app"
cd /tmp && cargo new -q app && cd app
printf "hello-stash = { version = \"=%s\", registry = \"stash\" }\n" "$VERSION" >> Cargo.toml
printf "fn main() { print!(\"{}\", hello_stash::hello()); }\n" > src/main.rs
[ "$(cargo run -q)" = "hello 42" ] || fail "the crate does not work"
grep -q "name = \"itoa\"" Cargo.lock || fail "Cargo.lock lacks itoa"

echo "== cargo search"
cargo search --registry stash hello-stash | grep -q "hello-stash = \"$VERSION\"" || fail "search"

echo "== cargo yank"
cargo yank -q --registry stash --version "$VERSION" hello-stash
cd /tmp && cargo new -q fresh && cd fresh
printf "hello-stash = { version = \"=%s\", registry = \"stash\" }\n" "$VERSION" >> Cargo.toml
if cargo generate-lockfile -q >/dev/null 2>&1; then fail "a new lockfile resolved to a yanked version"; fi
cargo yank -q --registry stash --version "$VERSION" --undo hello-stash
cargo generate-lockfile -q || fail "an unyanked version did not resolve"
echo "OK"
'
