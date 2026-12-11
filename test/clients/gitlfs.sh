#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Git LFS tests against the compose stack (make compose-up), with git and git lfs: objects pushed through
# a virtual repository (twice: objects the server has are not sent again), cloned and pulled, files locked, listed,
# verified on push and unlocked, and an object of a Hugging Face model taken from the upstream through the remote alone
# (checked against its SHA-256).
#
#   test/clients/gitlfs.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
ALPINE=alpine:3.22

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"lfs-local","format":"gitlfs","kind":"local"}'
repo '{"name":"lfs-remote","format":"gitlfs","kind":"remote","remote":{"url":"https://huggingface.co/hf-internal-testing/tiny-random-bert.git/info/lfs"}}'
repo '{"name":"lfs","format":"gitlfs","kind":"virtual","virtual":{"members":["lfs-local","lfs-remote"],"defaultDeploy":"lfs-local"}}'

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" "$ALPINE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
apk add -q git git-lfs >/tmp/apk.log 2>&1 || { cat /tmp/apk.log; fail "apk add"; }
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
git push -q origin main >/tmp/push.log 2>&1 || { cat /tmp/push.log; fail "git push"; }
grep -q "Uploading LFS objects: 100% (2/2)" /tmp/push.log || { cat /tmp/push.log; fail "two objects uploaded"; }
git lfs push --all origin >/tmp/push.log 2>&1 || { cat /tmp/push.log; fail "git lfs push again"; }

echo "== git clone and git lfs pull"
GIT_LFS_SKIP_SMUDGE=1 git clone -q /tmp/origin.git /tmp/clone
cd /tmp/clone
git config lfs.url "$API/gitlfs/lfs"
git lfs pull >/tmp/pull.log 2>&1 || { cat /tmp/pull.log; fail "git lfs pull"; }
cmp a.bin /tmp/work/a.bin || fail "a.bin differs"
cmp b.bin /tmp/work/b.bin || fail "b.bin differs"

echo "== git lfs lock, locks, a push that verifies them, unlock"
git lfs lock a.bin >/tmp/lock.log 2>&1 || { cat /tmp/lock.log; fail "git lfs lock"; }
git lfs lock a.bin >/tmp/lock.log 2>&1 && fail "a second lock on a.bin succeeded"
git lfs locks | grep -q "^a.bin" || fail "git lfs locks does not list a.bin"
git lfs locks --verify | grep -q "^O a.bin" || fail "git lfs locks --verify does not give a.bin as ours"
head -c 2000 /dev/urandom > a.bin
git commit -qam "change a locked file"
git push -q origin main >/tmp/push.log 2>&1 || { cat /tmp/push.log; fail "git push with a lock"; }
git lfs unlock a.bin >/tmp/lock.log 2>&1 || { cat /tmp/lock.log; fail "git lfs unlock"; }
test -z "$(git lfs locks)" || fail "a lock remains"

echo "== an object from huggingface.co through the remote alone"
OID=9922e8996d0c7e24c7f4e7a5d9c5b7303549f4ee94de0f1138b103014b51be13
git init -q /tmp/hf && cd /tmp/hf
git config lfs.url "$API/gitlfs/lfs-remote"
printf "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 540217\n" "$OID" |
	git lfs smudge pytorch_model.bin > /tmp/model.bin 2>/tmp/smudge.log || { cat /tmp/smudge.log; fail "git lfs smudge"; }
test "$(sha256sum /tmp/model.bin | cut -d" " -f1)" = "$OID" || fail "the object differs"
echo "git lfs tests passed"
'
