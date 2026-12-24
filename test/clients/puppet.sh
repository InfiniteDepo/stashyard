#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Puppet Forge tests against the compose stack (make compose-up), with puppet module install and r10k:
# two releases of a module published through a virtual repository (multipart, and JSON as the puppet_forge gem and
# pdk send it, one twice: an unchanged publish succeeds), the newest installed with a dependency from the upstream
# through the same virtual repository and applied, an older release installed by its version, a Puppetfile deployed
# with r10k (one module at :latest), and a module installed from the upstream through the remote alone. The upstream
# is a local repository seeded with puppetlabs-stdlib 9.6.0, or forgeapi.puppet.com with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/puppet.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
RUBY=ruby:3.3-slim@sha256:cda9dadf8f3f78c2e0021dc2932170ddf461ff1269ab96e0f931320a315c7b7c
PUPPET=8.10.0
R10K=5.0.3

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"puppet-local","format":"puppet","kind":"local"}'
REMOTE=$(remote_of puppet puppet-upstream https://forgeapi.puppet.com)
repo "{\"name\":\"puppet-remote\",\"format\":\"puppet\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"puppets","format":"puppet","kind":"virtual","virtual":{"members":["puppet-local","puppet-remote"],"defaultDeploy":"puppet-local"}}'

OWNER=stash$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e OWNER="$OWNER" -e PUPPET="$PUPPET" -e R10K="$R10K" \
	-e UPSTREAM="$UPSTREAM" "$RUBY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
gem install -N "puppet:$PUPPET" "r10k:$R10K" >/tmp/gem.log 2>&1 || { cat /tmp/gem.log; fail "gem install"; }
AUTH="Bearer $TOKEN"

# build <init.pp> <owner-name> <version> [dependencies]: a module as pdk build makes it, in /tmp/dist, byte for byte the
# same on every run.
build() {
	top="$2-$3"
	rm -rf "/tmp/build/$top" && mkdir -p "/tmp/build/$top/manifests" /tmp/dist
	printf "{\"name\":\"%s\",\"version\":\"%s\",\"author\":\"%s\",\"summary\":\"%s\",\"license\":\"Apache-2.0\",\"source\":\"https://git.example.org/%s\",\"dependencies\":[%s]}\n" \
		"$2" "$3" "${2%%-*}" "A test module" "$2" "${4-}" >"/tmp/build/$top/metadata.json"
	printf "%s\n" "$1" >"/tmp/build/$top/manifests/init.pp"
	tar -C /tmp/build --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "$top" | gzip -n >"/tmp/dist/$top.tar.gz"
}
# publish <file> <repository> <multipart|json>: the HTTP status. JSON is the body the puppet_forge gem (pdk release
# publish) sends: {"file": Base64.encode64(<the module>)}.
publish() {
	ruby -rnet/http -rjson -rbase64 -e '"'"'
		file, repo, kind = ARGV
		uri = URI("#{ENV["API"]}/puppet/#{repo}/v3/releases")
		req = Net::HTTP::Post.new(uri, "Authorization" => "Bearer #{ENV["TOKEN"]}")
		if kind == "json"
			req.content_type = "application/json"
			req.body = {file: Base64.encode64(File.binread(file))}.to_json
		else
			req.set_form([["file", File.open(file, "rb"), {filename: File.basename(file)}]], "multipart/form-data")
		end
		res = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https") { |http| http.request(req) }
		File.write("/tmp/publish.out", res.body.to_s)
		print res.code
	'"'"' "$@"
}

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with puppetlabs-stdlib 9.6.0"
	build "class stdlib {}" puppetlabs-stdlib 9.6.0
	code=$(publish /tmp/dist/puppetlabs-stdlib-9.6.0.tar.gz puppet-upstream multipart)
	[ "$code" = 201 ] || { cat /tmp/publish.out; fail "seed the upstream: HTTP $code"; }
fi

echo "== publish two releases (multipart, then JSON as pdk sends it, twice)"
build "class tools { notify { \"tools 1.0.0\": } }" "$OWNER-tools" 1.0.0
build "class tools { notify { \"tools 1.1.0 works\": } }" "$OWNER-tools" 1.1.0 \
	"{\"name\":\"puppetlabs/stdlib\",\"version_requirement\":\">= 9.0.0 < 10.0.0\"}"
code=$(publish "/tmp/dist/$OWNER-tools-1.0.0.tar.gz" puppets multipart)
[ "$code" = 201 ] || { cat /tmp/publish.out; fail "publish 1.0.0: HTTP $code"; }
for i in 1 2; do
	code=$(publish "/tmp/dist/$OWNER-tools-1.1.0.tar.gz" puppets json)
	[ "$code" = 201 ] || { cat /tmp/publish.out; fail "publish 1.1.0 ($i): HTTP $code"; }
done

echo "== puppet module install (the newest, with a dependency from the upstream)"
puppet module install "$OWNER-tools" --module_repository "$API/puppet/puppets" --forge_authorization "$AUTH" \
	--modulepath /tmp/m1 --target-dir /tmp/m1 >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install"; }
grep -q "\"version\":\"1.1.0\"" /tmp/m1/tools/metadata.json || { cat /tmp/install.log; fail "1.1.0 not installed"; }
test -f /tmp/m1/stdlib/metadata.json || { cat /tmp/install.log; fail "the dependency was not installed"; }
puppet apply --modulepath /tmp/m1 -e "include tools" 2>&1 | grep -q "tools 1.1.0 works" || fail "the installed module does not apply"

echo "== puppet module install (an older release)"
puppet module install "$OWNER-tools" --version 1.0.0 --ignore-dependencies --module_repository "$API/puppet/puppets" \
	--forge_authorization "$AUTH" --target-dir /tmp/m2 >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install 1.0.0"; }
grep -q "\"version\":\"1.0.0\"" /tmp/m2/tools/metadata.json || fail "1.0.0 not installed"

echo "== r10k puppetfile install"
mkdir -p /tmp/r10k && cd /tmp/r10k
cat >r10k.yaml <<EOF
cachedir: /tmp/r10k/cache
forge:
  baseurl: "$API/puppet/puppets"
  authorization_token: "$AUTH"
EOF
cat >Puppetfile <<EOF
mod "$OWNER-tools", :latest
mod "puppetlabs-stdlib", "9.6.0"
EOF
r10k puppetfile install --config r10k.yaml --moduledir /tmp/r10k/modules --verbose >/tmp/r10k.log 2>&1 ||
	{ cat /tmp/r10k.log; fail "r10k puppetfile install"; }
grep -q "\"version\":\"1.1.0\"" /tmp/r10k/modules/tools/metadata.json || { cat /tmp/r10k.log; fail "r10k did not install 1.1.0"; }
test -f /tmp/r10k/modules/stdlib/metadata.json || { cat /tmp/r10k.log; fail "r10k did not install stdlib"; }

echo "== a module from the upstream through the remote alone"
puppet module install puppetlabs-stdlib --version 9.6.0 --module_repository "$API/puppet/puppet-remote" \
	--forge_authorization "$AUTH" --target-dir /tmp/m3 >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install from the remote"; }
grep -q "\"version\": *\"9.6.0\"" /tmp/m3/stdlib/metadata.json || fail "not installed from the remote"
echo "puppet module install and r10k tests passed"
'
