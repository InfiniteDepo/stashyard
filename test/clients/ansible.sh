#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Ansible Galaxy tests against the compose stack (make compose-up), with ansible-galaxy: two versions of
# a collection built and published through a virtual repository (one twice: an unchanged publish succeeds), the
# newest installed with a dependency from the upstream through the same virtual repository, an older version
# installed by its version, and a collection installed from the upstream through the remote alone. The upstream is
# a local repository seeded with community.library_inventory_filtering_v1 1.0.0, or galaxy.ansible.com with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/ansible.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
PYTHON=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ANSIBLE=ansible-core==2.22.1

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"ansible-local","format":"ansible","kind":"local"}'
REMOTE=$(remote_of ansible ansible-upstream https://galaxy.ansible.com/api/ /ansible/ansible-upstream/api/)
repo "{\"name\":\"ansible-remote\",\"format\":\"ansible\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"ansibles","format":"ansible","kind":"virtual","virtual":{"members":["ansible-local","ansible-remote"],"defaultDeploy":"ansible-local"}}'

NS=stash$(date +%s)

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e NS="$NS" -e ANSIBLE="$ANSIBLE" -e UPSTREAM="$UPSTREAM" "$PYTHON" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
pip install -q --root-user-action=ignore "$ANSIBLE" >/tmp/pip.log 2>&1 || { cat /tmp/pip.log; fail "pip install"; }
mkdir -p /tmp/work && cd /tmp/work
cat > ansible.cfg <<EOF
[galaxy]
server_list = stash, remote

[galaxy_server.stash]
url = $API/ansible/ansibles/
token = $TOKEN

[galaxy_server.remote]
url = $API/ansible/ansible-remote/
token = $TOKEN
EOF
export ANSIBLE_CONFIG=/tmp/work/ansible.cfg

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with community.library_inventory_filtering_v1 1.0.0"
	ansible-galaxy collection init community.library_inventory_filtering_v1 --init-path /tmp/seed >/dev/null
	sed -i "s/^version: .*/version: 1.0.0/" /tmp/seed/community/library_inventory_filtering_v1/galaxy.yml
	ansible-galaxy collection build --output-path /tmp/seed /tmp/seed/community/library_inventory_filtering_v1 >/dev/null
	# A rerun builds another archive of 1.0.0: the upstream keeps the first.
	ansible-galaxy collection publish --server "$API/ansible/ansible-upstream/" --token "$TOKEN" /tmp/seed/community-library_inventory_filtering_v1-1.0.0.tar.gz >/tmp/seed.log 2>&1 ||
		ansible-galaxy collection download --server "$API/ansible/ansible-upstream/" --token "$TOKEN" -p /tmp/seed/got "community.library_inventory_filtering_v1:==1.0.0" >>/tmp/seed.log 2>&1 ||
		{ cat /tmp/seed.log; fail "seed the upstream"; }
fi

echo "== ansible-galaxy collection build and publish"
ansible-galaxy collection init "$NS.tools" >/dev/null
cd "$NS/tools"
mkdir -p plugins/filter
printf "def double(x):\n    return x * 2\n\nclass FilterModule:\n    def filters(self):\n        return {\"double\": double}\n" > plugins/filter/double.py
sed -i "s/^version: .*/version: 1.0.0/" galaxy.yml
ansible-galaxy collection build --output-path /tmp/dist >/dev/null
sed -i "s/^version: .*/version: 1.1.0/; s/^dependencies: .*/dependencies: {\"community.library_inventory_filtering_v1\": \"==1.0.0\"}/" galaxy.yml
ansible-galaxy collection build --output-path /tmp/dist >/dev/null
cd /tmp/work
for v in 1.0.0 1.1.0 1.1.0; do
	ansible-galaxy collection publish --server stash "/tmp/dist/$NS-tools-$v.tar.gz" >/tmp/publish.log 2>&1 ||
		{ cat /tmp/publish.log; fail "publish $v"; }
done
grep -q "imported" /tmp/publish.log || { cat /tmp/publish.log; fail "the import was not reported"; }

echo "== ansible-galaxy collection install (the newest, with a dependency from the upstream)"
ansible-galaxy collection install --server stash -p /tmp/c1 "$NS.tools" >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install"; }
grep -q "\"version\": \"1.1.0\"" "/tmp/c1/ansible_collections/$NS/tools/MANIFEST.json" || fail "1.1.0 not installed"
test -f /tmp/c1/ansible_collections/community/library_inventory_filtering_v1/MANIFEST.json || { cat /tmp/install.log; fail "the dependency was not installed"; }

echo "== ansible-galaxy collection install (an older version)"
ansible-galaxy collection install --server stash -p /tmp/c2 "$NS.tools:==1.0.0" >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install 1.0.0"; }
grep -q "\"version\": \"1.0.0\"" "/tmp/c2/ansible_collections/$NS/tools/MANIFEST.json" || fail "1.0.0 not installed"
ANSIBLE_COLLECTIONS_PATH=/tmp/c2 ansible localhost -m debug -a "msg={{ 21 | $NS.tools.double }}" 2>/dev/null | grep -q "\"msg\": 42" ||
	fail "the installed filter does not work"

echo "== a collection from the upstream through the remote alone"
ansible-galaxy collection install --server remote -p /tmp/c3 "community.library_inventory_filtering_v1:==1.0.0" >/tmp/install.log 2>&1 ||
	{ cat /tmp/install.log; fail "install from the remote"; }
test -f /tmp/c3/ansible_collections/community/library_inventory_filtering_v1/MANIFEST.json || fail "not installed from the remote"
echo "ansible-galaxy tests passed"
'
