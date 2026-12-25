#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Hex tests against the compose stack (make compose-up): a package published with mix hex.publish through
# a virtual repository (twice: the same tarball again succeeds), an app resolving it together with jason from the
# remote, via the virtual repository and its signed registry (mix deps.get, then mix run), rebar3 fetching it through
# the virtual repository, jason through the remote alone, retire and unretire, and a revert. The upstream is a local
# repository seeded with jason 1.4.4, or hex.pm with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/hex.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
# Comes with rebar3; mix installs Hex itself from builds.hex.pm (mix local.hex).
ELIXIR=elixir:1.18@sha256:655f4e816c97653eba05f9f87b66c004ea55819854d4924c86bfc5236199cb5e

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"hex-local","format":"hex","kind":"local"}'
. "$(dirname "$0")/upstream.sh"
REMOTE=$(remote_of hex hex-upstream https://repo.hex.pm)
repo "{\"name\":\"hex-remote\",\"format\":\"hex\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"hexes","format":"hex","kind":"virtual","virtual":{"members":["hex-local","hex-remote"],"defaultDeploy":"hex-local"}}'
# The virtual repository signs only what it verified. hex.pm's key is built in; the hermetic upstream's is set here.
if ! live; then
	key=$(curl -fsS -H "Authorization: Bearer $TOKEN" "$API/hex/hex-upstream/public_key")
	code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "$key" \
		"$API/hex/hex-remote/public_key")
	[ "$code" = 204 ] || { echo "trust the upstream's key: HTTP $code" >&2; exit 1; }
fi

# Hex package versions are semantic versions; a fresh one each run, as the other client tests do.
VERSION=1.0.$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e UPSTREAM="$UPSTREAM" "$ELIXIR" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export MIX_HOME=/tmp/mix HEX_HOME=/tmp/hex HEX_API_KEY="$TOKEN"
mix local.hex --force >/dev/null

# publish <repository>: mix hex.publish of the project in the current directory.
publish() {
	HEX_API_URL="$API/hex/$1/api" mix hex.publish package --yes >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; return 1; }
}
# project <dir> <name> <version> <deps> <code>: a mix project.
project() {
	mkdir -p "$1/lib" && cd "$1"
	cat > mix.exs <<EOF
defmodule :$2_mix_project do
  use Mix.Project
  def project, do: [app: :$2, version: "$3", elixir: "~> 1.14", deps: [$4],
    description: "A package published to Stashyard by the Hex client tests.",
    package: [licenses: ["Apache-2.0"], links: %{"Source" => "https://registry.example.org/$2"}]]
  def application, do: []
end
EOF
	echo "$5" > "lib/$2.ex"
}

if [ "$UPSTREAM" = hermetic ] && ! curl -fs -o /dev/null -H "Authorization: Bearer $TOKEN" \
	"$API/hex/hex-upstream/tarballs/jason-1.4.4.tar"; then
	echo "== seed the upstream with jason 1.4.4"
	project /tmp/jason jason 1.4.4 "" "defmodule Jason do def encode!(s) when is_binary(s), do: ~s(\"#{s}\") end"
	publish hex-upstream || fail "seed jason"
fi

echo "== mix hex.publish"
project /tmp/stash_hello stash_hello "$VERSION" "" "defmodule StashHello do def hello, do: \"hello from stashyard\" end"
publish hexes || fail "mix hex.publish"
publish hexes || fail "mix hex.publish again"

echo "== mix deps.get through the virtual repository (signed by it)"
curl -fsS -H "Authorization: Bearer $TOKEN" -o /tmp/hexes.pem "$API/hex/hexes/public_key"
mix hex.repo add hexes "$API/hex/hexes" --public-key /tmp/hexes.pem --auth-key "$TOKEN"
project /tmp/app app 0.1.0 "{:stash_hello, \"$VERSION\", repo: \"hexes\"}, {:jason, \"1.4.4\", repo: \"hexes\"}" \
	"defmodule App do def run, do: IO.puts(Jason.encode!(StashHello.hello())) end"
mix deps.get >/tmp/get.log 2>&1 || { cat /tmp/get.log; fail "mix deps.get"; }
out=$(mix run -e App.run 2>/tmp/run.log | tail -1) || { cat /tmp/run.log; fail "mix run"; }
[ "$out" = "\"hello from stashyard\"" ] || { cat /tmp/run.log; fail "mix run printed: $out"; }

echo "== rebar3 through the virtual repository"
mkdir -p /tmp/rebar/src && cd /tmp/rebar
key=$(sed "s/\$/\\\\n/" /tmp/hexes.pem | tr -d "\n")
cat > rebar.config <<EOF
{hex, [{repos, [#{name => <<"hexes">>, repo_url => <<"$API/hex/hexes">>,
                  repo_public_key => <<"$key">>, repo_key => <<"$TOKEN">>}]}]}.
{deps, [{stash_hello, "$VERSION"}]}.
EOF
printf "%s\n" "{application, rapp, [{vsn, \"0.1.0\"}, {applications, [kernel, stdlib]}]}." > src/rapp.app.src
REBAR_CACHE_DIR=/tmp/rebar-cache rebar3 get-deps >/tmp/rebar.log 2>&1 || { cat /tmp/rebar.log; fail "rebar3 get-deps"; }
[ -f _build/default/lib/stash_hello/lib/stash_hello.ex ] || { cat /tmp/rebar.log; fail "rebar3 did not fetch stash_hello"; }

echo "== jason through the remote alone"
rm -rf /tmp/hex/cache /tmp/remote
if [ "$UPSTREAM" = hermetic ]; then
	# The remote serves the upstream repository as it is: its name and its key.
	curl -fsS -H "Authorization: Bearer $TOKEN" -o /tmp/upstream.pem "$API/hex/hex-remote/public_key"
	mix hex.repo add hex-upstream "$API/hex/hex-remote" --public-key /tmp/upstream.pem --auth-key "$TOKEN"
	dep="{:jason, \"1.4.4\", repo: \"hex-upstream\"}"
else
	# Hex 2.8 sends credentials only to a trusted mirror, and without --no-oauth-exchange it would first trade the
	# key for an OAuth token at hex.pm (docs/formats/hex.md).
	export HEX_TRUSTED_MIRROR="$API/hex/hex-remote"
	mix hex.repo set hexpm --auth-key "$TOKEN" --no-oauth-exchange
	dep="{:jason, \"1.4.4\"}"
fi
project /tmp/remote remote_app 0.1.0 "$dep" "defmodule RemoteApp do end"
mix deps.get >/tmp/get.log 2>&1 || { cat /tmp/get.log; fail "mix deps.get from the remote"; }
[ -f deps/jason/mix.exs ] || { cat /tmp/get.log; fail "jason not fetched"; }

echo "== retire, unretire and revert"
cd /tmp/stash_hello
export HEX_API_URL="$API/hex/hexes/api"
mix hex.retire stash_hello "$VERSION" security --message "a test retirement" >/tmp/retire.log 2>&1 || { cat /tmp/retire.log; fail "mix hex.retire"; }
mix hex.retire stash_hello "$VERSION" --unretire >/tmp/retire.log 2>&1 || { cat /tmp/retire.log; fail "mix hex.retire --unretire"; }
mix hex.publish --revert "$VERSION" >/tmp/revert.log 2>&1 || { cat /tmp/revert.log; fail "mix hex.publish --revert"; }
'

echo "== reverted release"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$API/hex/hex-local/tarballs/stash_hello-$VERSION.tar")
[ "$code" = 404 ] || { echo "FAIL: reverted tarball still served: HTTP $code" >&2; exit 1; }
echo OK
