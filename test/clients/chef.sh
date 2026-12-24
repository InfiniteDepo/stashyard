#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Chef Supermarket tests against the compose stack (make compose-up), with Berkshelf and knife: two
# versions of a cookbook shared through a virtual repository as knife supermarket share sends a share (multipart
# "tarball" and "cookbook"; one twice: an unchanged share succeeds, one with metadata.json, one with metadata.rb
# alone), the newest installed and vendored with berks with a dependency from the upstream through the same virtual
# repository, an older version pinned in a Berksfile, knife supermarket search, list and show with credentials in
# the site URL, knife supermarket download through an anonymous repository, knife supermarket unshare, and a
# cookbook installed from the upstream through the remote alone. Berkshelf sends its API key as an artifactory
# source's api_key. The upstream is a local repository seeded with apt 7.5.0, or supermarket.chef.io with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/chef.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
# The full image: Berkshelf's dependencies build native extensions.
RUBY=ruby:3.3-bookworm@sha256:20ffbb0a184b19ac2023651efbe8e838240a49339645fe7666fade23d644ae89
BERKSHELF=8.1.31
KNIFE=19.0.153

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"chef-local","format":"chef","kind":"local"}'
REMOTE=$(remote_of chef chef-upstream https://supermarket.chef.io)
repo "{\"name\":\"chef-remote\",\"format\":\"chef\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"chefs","format":"chef","kind":"virtual","virtual":{"members":["chef-local","chef-remote"],"defaultDeploy":"chef-local"}}'
# An anonymous remote of the same upstream, for knife supermarket download, which follows links without credentials.
repo "{\"name\":\"chef-public\",\"format\":\"chef\",\"kind\":\"remote\",\"anonymousRead\":true,\"remote\":$REMOTE}"

NAME=stash$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e NAME="$NAME" -e BERKSHELF="$BERKSHELF" -e KNIFE="$KNIFE" \
	-e UPSTREAM="$UPSTREAM" -e CHEF_LICENSE=accept-no-persist "$RUBY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
gem install -N "berkshelf:$BERKSHELF" "knife:$KNIFE" >/tmp/gem.log 2>&1 || { cat /tmp/gem.log; fail "gem install"; }
# The site URL with credentials, as knife sends them (basic auth).
SITE=$(echo "$API" | sed "s|://|://admin:$TOKEN@|")/chef/chefs

# build <name> <version> <recipe> [depends line] [json]: a cookbook as knife supermarket share makes it, in /tmp/dist,
# with metadata.json generated from metadata.rb (json) or metadata.rb alone, byte for byte the same on every run.
build() {
	rm -rf "/tmp/build/$1" && mkdir -p "/tmp/build/$1/recipes" /tmp/dist
	printf "name \"%s\"\nversion \"%s\"\nmaintainer \"Stashyard tests\"\nlicense \"Apache-2.0\"\ndescription \"A test cookbook\"\n%s\n" \
		"$1" "$2" "${4-}" >"/tmp/build/$1/metadata.rb"
	printf "%s\n" "$3" >"/tmp/build/$1/recipes/default.rb"
	if [ "${5-}" = json ]; then
		knife cookbook metadata "$1" -o /tmp/build >/tmp/metadata.log 2>&1 || { cat /tmp/metadata.log; fail "knife cookbook metadata"; }
	fi
	tar -C /tmp/build --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "$1" | gzip -n >"/tmp/dist/$1-$2.tgz"
}
# share <file> <repository>: the HTTP status of a share, sent as knife supermarket share sends it.
share() {
	curl -s -o /tmp/share.out -w "%{http_code}" -H "Authorization: Bearer $TOKEN" -F "tarball=@$1" \
		-F "cookbook={\"category\":\"Other\"}" "$API/chef/$2/api/v1/cookbooks"
}

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with apt 7.5.0"
	build apt 7.5.0 "log \"apt from the upstream\""
	code=$(share /tmp/dist/apt-7.5.0.tgz chef-upstream)
	[ "$code" = 201 ] || { cat /tmp/share.out; fail "seed the upstream: HTTP $code"; }
fi

echo "== share two versions (metadata.rb alone, then metadata.json, twice)"
build "$NAME" 1.0.0 "log \"$NAME 1.0.0\""
code=$(share "/tmp/dist/$NAME-1.0.0.tgz" chefs)
[ "$code" = 201 ] || { cat /tmp/share.out; fail "share 1.0.0: HTTP $code"; }
build "$NAME" 1.1.0 "log \"$NAME 1.1.0 works\"" "depends \"apt\", \"~> 7.5.0\"" json
for i in 1 2; do
	code=$(share "/tmp/dist/$NAME-1.1.0.tgz" chefs)
	[ "$code" = 201 ] || { cat /tmp/share.out; fail "share 1.1.0 ($i): HTTP $code"; }
done

echo "== berks install and vendor (the newest, with a dependency from the upstream)"
mkdir -p /tmp/b1 && cd /tmp/b1
cat >Berksfile <<EOF
source({ artifactory: "$API/chef/chefs" }, api_key: ENV["STASHYARD_API_KEY"])

cookbook "$NAME"
EOF
export STASHYARD_API_KEY="$TOKEN"
berks install >/tmp/berks.log 2>&1 || { cat /tmp/berks.log; fail "berks install"; }
berks vendor /tmp/b1/vendor >>/tmp/berks.log 2>&1 || { cat /tmp/berks.log; fail "berks vendor"; }
grep -q "\"version\": *\"1.1.0\"" "/tmp/b1/vendor/$NAME/metadata.json" || { cat /tmp/berks.log; fail "1.1.0 not installed"; }
grep -q "$NAME 1.1.0 works" "/tmp/b1/vendor/$NAME/recipes/default.rb" || fail "the vendored recipe differs"
test -f /tmp/b1/vendor/apt/metadata.json || { cat /tmp/berks.log; fail "the dependency was not installed"; }

echo "== berks install (an older version, pinned)"
mkdir -p /tmp/b2 && cd /tmp/b2
cat >Berksfile <<EOF
source({ artifactory: "$API/chef/chefs" }, api_key: ENV["STASHYARD_API_KEY"])

cookbook "$NAME", "= 1.0.0"
EOF
berks vendor /tmp/b2/vendor >/tmp/berks.log 2>&1 || { cat /tmp/berks.log; fail "berks vendor 1.0.0"; }
grep -q "\"version\": *\"1.0.0\"" "/tmp/b2/vendor/$NAME/metadata.json" || { cat /tmp/berks.log; fail "1.0.0 not installed"; }

echo "== knife supermarket search, list and show (credentials in the site URL)"
cd /tmp
knife supermarket search "$NAME" -m "$SITE" >/tmp/knife.log 2>&1 || { cat /tmp/knife.log; fail "knife supermarket search"; }
grep -q "$NAME" /tmp/knife.log || { cat /tmp/knife.log; fail "knife supermarket search did not find $NAME"; }
knife supermarket list -m "$SITE" >/tmp/knife.log 2>&1 || { cat /tmp/knife.log; fail "knife supermarket list"; }
grep -q "$NAME" /tmp/knife.log || { cat /tmp/knife.log; fail "knife supermarket list did not list $NAME"; }
knife supermarket show "$NAME" 1.1.0 -m "$SITE" >/tmp/knife.log 2>&1 || { cat /tmp/knife.log; fail "knife supermarket show"; }
grep -q "versions/1.1.0/download" /tmp/knife.log || { cat /tmp/knife.log; fail "knife supermarket show gave no file"; }

echo "== knife supermarket download (an anonymous repository)"
knife supermarket download apt 7.5.0 -m "$API/chef/chef-public" -f /tmp/apt.tgz >/tmp/knife.log 2>&1 ||
	{ cat /tmp/knife.log; fail "knife supermarket download"; }
tar -tzf /tmp/apt.tgz | grep -q "^apt/metadata" || fail "knife supermarket download got no cookbook"

echo "== knife supermarket unshare"
# knife signs the request with a client key, which the server does not check: any key will do.
ruby -ropenssl -e "File.write(\"/tmp/knife.pem\", OpenSSL::PKey::RSA.new(2048).to_pem)"
knife supermarket unshare "$NAME" -y -m "$SITE" -u stash -k /tmp/knife.pem >/tmp/knife.log 2>&1 ||
	{ cat /tmp/knife.log; fail "knife supermarket unshare"; }
code=$(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TOKEN" "$API/chef/chefs/api/v1/cookbooks/$NAME")
[ "$code" = 404 ] || fail "the cookbook is still shared: HTTP $code"

echo "== a cookbook from the upstream through the remote alone"
mkdir -p /tmp/b3 && cd /tmp/b3
cat >Berksfile <<EOF
source({ artifactory: "$API/chef/chef-remote" }, api_key: ENV["STASHYARD_API_KEY"])

cookbook "apt", "= 7.5.0"
EOF
berks vendor /tmp/b3/vendor >/tmp/berks.log 2>&1 || { cat /tmp/berks.log; fail "berks vendor from the remote"; }
grep -q "\"version\": *\"7.5.0\"" /tmp/b3/vendor/apt/metadata.json || { cat /tmp/berks.log; fail "not installed from the remote"; }
echo "Berkshelf and knife supermarket tests passed"
'
