#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client RubyGems tests against the compose stack (make compose-up): gem build and gem push through the
# virtual repository (a changed re-push refused, the same gem again accepted), gem install and Bundler installing
# the pushed gem with a dependency (rainbow) through the remote, the legacy index (gem search), and gem yank. The
# upstream is a local repository seeded with rainbow 3.1.1, or rubygems.org with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh).
#
#   test/clients/rubygems.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
RUBY=ruby:3.3-slim@sha256:cda9dadf8f3f78c2e0021dc2932170ddf461ff1269ab96e0f931320a315c7b7c

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"gems-local","format":"rubygems","kind":"local"}'
. "$(dirname "$0")/upstream.sh"
REMOTE=$(remote_of rubygems gems-upstream https://rubygems.org)
repo "{\"name\":\"gems-remote\",\"format\":\"rubygems\",\"kind\":\"remote\",\"remote\":$REMOTE}"
# Dependencies from rubygems.org may have known vulnerabilities, so the repository the clients use reports them
# instead of blocking (the gate itself is covered by internal/app/rubygems_test.go).
repo '{"name":"gems","format":"rubygems","kind":"virtual","virtual":{"members":["gems-local","gems-remote"],"defaultDeploy":"gems-local"},"vulnerabilities":{"mode":"report-only"}}'

HOST="$API/rubygems/gems"
SOURCE="http://admin:$TOKEN@${API#http://}/rubygems/gems/"
VERSION=1.0.$(date +%s)

docker run --rm --network host -e HOST="$HOST" -e SOURCE="$SOURCE" -e TOKEN="$TOKEN" -e VERSION="$VERSION" \
	-e UPSTREAM="$UPSTREAM" -e API="$API" "$RUBY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
export GEM_HOST_API_KEY="$TOKEN"
if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with rainbow 3.1.1"
	mkdir -p /tmp/rainbow/lib && cd /tmp/rainbow
	printf "%s\n" "Gem::Specification.new do |s|" "  s.name = \"rainbow\"" "  s.version = \"3.1.1\"" "  s.summary = \"A stand-in\"" \
		"  s.authors = [\"Example Author\"]" "  s.license = \"MIT\"" "  s.files = [\"lib/rainbow.rb\"]" "end" > rainbow.gemspec
	echo "module Rainbow; end" > lib/rainbow.rb
	gem build -q rainbow.gemspec >/dev/null
	UP="http://admin:$TOKEN@${API#http://}/rubygems/gems-upstream/"
	gem push --host "$API/rubygems/gems-upstream" rainbow-3.1.1.gem >/dev/null 2>&1 ||
		gem search --clear-sources --source "$UP" --remote --exact rainbow | grep -q "rainbow (3.1.1)" || fail "seed rainbow"
fi
mkdir -p /tmp/hello/lib && cd /tmp/hello
cat > hello_stash.gemspec <<EOF
Gem::Specification.new do |s|
  s.name = "hello_stash"
  s.version = "$VERSION"
  s.summary = "A test gem"
  s.authors = ["Example Author"]
  s.email = "owner@example.com"
  s.license = "Apache-2.0"
  s.files = ["lib/hello_stash.rb"]
  s.required_ruby_version = ">= 2.7"
  s.add_dependency "rainbow", "~> 3.0"
end
EOF
echo "module HelloStash; def self.hello = \"hello\"; end" > lib/hello_stash.rb

echo "== gem push"
gem build -q hello_stash.gemspec >/dev/null
gem push --host "$HOST" "hello_stash-$VERSION.gem"
cp "hello_stash-$VERSION.gem" /tmp/first.gem
echo "# rebuilt" >> lib/hello_stash.rb
gem build -q hello_stash.gemspec >/dev/null
if gem push --host "$HOST" "hello_stash-$VERSION.gem" >/dev/null 2>&1; then fail "re-pushing $VERSION with different content was accepted"; fi
gem push --host "$HOST" /tmp/first.gem >/dev/null # the same gem again: a retried push succeeds

echo "== gem install"
gem install --clear-sources --source "$SOURCE" --no-document hello_stash -v "$VERSION"
[ "$(ruby -e "require \"hello_stash\"; require \"rainbow\"; print HelloStash.hello")" = hello ] || fail "the gem does not work"
gem search --clear-sources --source "$SOURCE" --remote hello_stash | grep -q "hello_stash ($VERSION)" || fail "gem search"
gem uninstall -a -x hello_stash rainbow >/dev/null

echo "== bundler"
mkdir -p /tmp/app && cd /tmp/app
printf "%s\n" "source \"$SOURCE\"" "gem \"hello_stash\", \"$VERSION\"" > Gemfile
bundle config set --local path vendor/bundle
bundle install --quiet
[ "$(bundle exec ruby -e "require \"hello_stash\"; print HelloStash.hello")" = hello ] || fail "bundle exec"
grep -q "rainbow (3" Gemfile.lock || fail "Gemfile.lock lacks rainbow"

echo "== gem yank"
gem yank --host "$HOST" hello_stash -v "$VERSION"
if gem install --clear-sources --source "$SOURCE" --no-document hello_stash -v "$VERSION" >/dev/null 2>&1; then
	fail "a yanked version installed"
fi
echo "OK"
'
