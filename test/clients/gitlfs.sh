#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Git LFS tests against the compose stack (make compose-up), with git and git lfs: objects pushed through
# a virtual repository (twice: objects the server has are not sent again), cloned and pulled, files locked, listed,
# verified on push and unlocked, and an object taken from the upstream through the remote alone (checked against its
# SHA-256). The upstream is a local repository seeded with an object of its own, or a Hugging Face model's LFS
# endpoint (an object of hf-internal-testing/tiny-random-bert) with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh).
#
#   test/clients/gitlfs.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
ALPINE=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"lfs-local","format":"gitlfs","kind":"local"}'
REMOTE=$(remote_of gitlfs lfs-upstream https://huggingface.co/hf-internal-testing/tiny-random-bert.git/info/lfs)
repo "{\"name\":\"lfs-remote\",\"format\":\"gitlfs\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"lfs","format":"gitlfs","kind":"virtual","virtual":{"members":["lfs-local","lfs-remote"],"defaultDeploy":"lfs-local"}}'

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e UPSTREAM="$UPSTREAM" "$ALPINE" sh -eu -c '
# fail reports a failure, with the end of a log if one is given, also as a GitHub Actions annotation (readable
# without the job log).
fail() {
	msg="FAIL: $1"
	if [ -n "${2:-}" ]; then cat "$2" >&2; msg="$msg: $(tail -n 15 "$2" | tr "\n" "|")"; fi
	echo "::error title=git lfs client tests::$msg"
	echo "$msg" >&2
	exit 1
}
apk add -q git git-lfs curl >/tmp/apk.log 2>&1 || { fail "apk add" /tmp/apk.log; }
git config --global user.name tester
git config --global user.email owner@example.com
git config --global init.defaultBranch main
git config --global credential.helper store
echo "http://admin:$TOKEN@${API#http://}" > ~/.git-credentials
git lfs install >/dev/null

echo "== git push (objects through the virtual repository)"
git init -q --bare /tmp/origin.git
git init -q /tmp/work && cd /tmp/work
git config lfs.url "$API/gitlfs/lfs"
git config lfs.locksverify true
git lfs track "*.bin" >/dev/null
head -c 3000000 /dev/urandom > a.bin
head -c 1000 /dev/urandom > b.bin
git add .gitattributes a.bin b.bin && git commit -qm "two objects"
git remote add origin /tmp/origin.git
git push -q origin main >/tmp/push.log 2>&1 || { fail "git push" /tmp/push.log; }
# The objects are in the deploy target of the virtual repository (git push -q prints no progress to check).
for f in a.bin b.bin; do
	oid=$(sha256sum "$f" | cut -d" " -f1)
	curl -fsS -o /tmp/object -H "Authorization: Bearer $TOKEN" "$API/gitlfs/lfs-local/objects/$oid" ||
		fail "$f is not in lfs-local" /tmp/push.log
	test "$(sha256sum /tmp/object | cut -d" " -f1)" = "$oid" || fail "$f differs in lfs-local"
done
git lfs push --all origin >/tmp/push.log 2>&1 || { fail "git lfs push again" /tmp/push.log; }

echo "== git clone and git lfs pull"
GIT_LFS_SKIP_SMUDGE=1 git clone -q /tmp/origin.git /tmp/clone
cd /tmp/clone
git config lfs.url "$API/gitlfs/lfs"
git lfs pull >/tmp/pull.log 2>&1 || { fail "git lfs pull" /tmp/pull.log; }
cmp a.bin /tmp/work/a.bin || fail "a.bin differs"
cmp b.bin /tmp/work/b.bin || fail "b.bin differs"

echo "== git lfs lock, locks, a push that verifies them, unlock"
git lfs lock a.bin >/tmp/lock.log 2>&1 || { fail "git lfs lock" /tmp/lock.log; }
git lfs lock a.bin >/tmp/lock.log 2>&1 && fail "a second lock on a.bin succeeded"
git lfs locks | grep -q "^a.bin" || fail "git lfs locks does not list a.bin"
git lfs locks --verify | grep -q "^O a.bin" || fail "git lfs locks --verify does not give a.bin as ours"
head -c 2000 /dev/urandom > a.bin
git commit -qam "change a locked file"
git push -q origin main >/tmp/push.log 2>&1 || { fail "git push with a lock" /tmp/push.log; }
git lfs unlock a.bin >/tmp/lock.log 2>&1 || { fail "git lfs unlock" /tmp/lock.log; }
test -z "$(git lfs locks)" || fail "a lock remains"

OID=9922e8996d0c7e24c7f4e7a5d9c5b7303549f4ee94de0f1138b103014b51be13
SIZE=540217
if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with an object"
	git init -q --bare /tmp/seed.git
	git init -q /tmp/seed && cd /tmp/seed
	git config lfs.url "$API/gitlfs/lfs-upstream"
	git lfs track "*.bin" >/dev/null
	seq 100000 > pytorch_model.bin # the same object on every run
	git add .gitattributes pytorch_model.bin && git commit -qm "an object"
	git lfs push --all /tmp/seed.git >/tmp/push.log 2>&1 || { fail "seed the upstream" /tmp/push.log; }
	OID=$(sha256sum pytorch_model.bin | cut -d" " -f1)
	SIZE=$(wc -c < pytorch_model.bin)
fi

echo "== an object from the upstream through the remote alone"
git init -q /tmp/hf && cd /tmp/hf
git config lfs.url "$API/gitlfs/lfs-remote"
printf "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %s\n" "$OID" "$SIZE" |
	git lfs smudge pytorch_model.bin > /tmp/model.bin 2>/tmp/smudge.log || { fail "git lfs smudge" /tmp/smudge.log; }
test "$(sha256sum /tmp/model.bin | cut -d" " -f1)" = "$OID" || fail "the object differs"
echo "git lfs tests passed"
'
