#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client dnf tests against the compose stack (make compose-up): remotes of the Rocky Linux 9 BaseOS and
# AppStream repositories (their repomd.xml signatures checked against the Rocky key stored as the remotes' trusted
# keyring), dnf install through a virtual repository that merges and re-signs their metadata with its own key, a
# package built with rpmbuild and uploaded through the virtual repository (a changed re-upload refused), installed
# and run, dnf through a remote alone with the Rocky key, and a delete.
#
#   test/clients/rpm.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
ROCKY=rockylinux/rockylinux:9
MIRROR=https://dl.rockylinux.org/pub/rocky/9
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"rpm-local","format":"rpm","kind":"local"}'
repo '{"name":"rpm-baseos","format":"rpm","kind":"remote","remote":{"url":"'$MIRROR'/BaseOS/x86_64/os"}}'
repo '{"name":"rpm-appstream","format":"rpm","kind":"remote","remote":{"url":"'$MIRROR'/AppStream/x86_64/os"}}'
repo '{"name":"rpm","format":"rpm","kind":"virtual","virtual":{"members":["rpm-local","rpm-baseos","rpm-appstream"],"defaultDeploy":"rpm-local"}}'

echo "== the remotes' trusted keyring and the virtual repository's key"
docker run --rm "$ROCKY" cat /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 > "$WORK/rocky.asc"
for r in rpm-baseos rpm-appstream; do
	code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/rocky.asc" "$API/rpm/$r/trusted.gpg")
	[ "$code" = 204 ] || { echo "FAIL: store the trusted keyring of $r: HTTP $code" >&2; exit 1; }
done
curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/stash.asc" "$API/rpm/rpm/repodata/repomd.xml.key"

VERSION=1.0.$(date +%s)

docker run --rm --network host -v "$WORK/stash.asc:/etc/pki/rpm-gpg/stash.asc:ro" \
	-e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" "$ROCKY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
rm -f /etc/yum.repos.d/*.repo
cat > /etc/yum.repos.d/stash.repo <<EOF
[stash]
name=Stashyard
baseurl=$API/rpm/rpm/
username=admin
password=$TOKEN
gpgcheck=0
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/stash.asc
EOF

echo "== dnf install through the virtual repository"
dnf -y -q makecache >/tmp/makecache.log 2>&1 || { cat /tmp/makecache.log; fail "dnf makecache"; }
dnf -y -q install rpm-build dnf-plugins-core >/dev/null || fail "install rpm-build and dnf-plugins-core"

echo "== build and upload a package"
mkdir -p /root/rpmbuild/SPECS
build() {
	cat > /root/rpmbuild/SPECS/hello.spec <<EOF
Name: hello-stash
Version: $VERSION
Release: 1
Summary: says hello from Stashyard
License: MIT
BuildArch: noarch
Requires: bash
%description
Says hello from Stashyard.
%install
mkdir -p %{buildroot}/usr/bin
printf "#!/bin/sh\necho hello from stashyard\n# %s\n" "$1" > %{buildroot}/usr/bin/hello-stash
chmod 755 %{buildroot}/usr/bin/hello-stash
%files
/usr/bin/hello-stash
EOF
	rm -rf /root/rpmbuild/RPMS
	rpmbuild -bb /root/rpmbuild/SPECS/hello.spec >/tmp/build.log 2>&1 || { cat /tmp/build.log; fail "rpmbuild"; }
	cp /root/rpmbuild/RPMS/noarch/hello-stash-$VERSION-1.noarch.rpm "$2"
}
build first /tmp/hello.rpm
upload() { curl -fsS -o /dev/null -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$1" "$API/rpm/rpm/el9/hello-stash.rpm"; }
upload /tmp/hello.rpm || fail "upload"
upload /tmp/hello.rpm || fail "a retried upload was refused"
sleep 1
build changed /tmp/changed.rpm
if upload /tmp/changed.rpm 2>/dev/null; then fail "re-uploading $VERSION with different content was accepted"; fi

echo "== install the uploaded package"
dnf -q clean expire-cache >/dev/null
dnf -q info hello-stash 2>/dev/null | grep -q "$VERSION" || fail "the package is not listed"
dnf -y -q install hello-stash >/dev/null || fail "install hello-stash"
[ "$(hello-stash)" = "hello from stashyard" ] || fail "hello-stash did not run"
mkdir /tmp/dl && cd /tmp/dl && dnf -q download hello-stash >/dev/null 2>&1 || fail "download hello-stash"
cmp -s /tmp/dl/hello-stash-$VERSION-1.noarch.rpm /tmp/hello.rpm || fail "the downloaded package differs"
'

echo "== dnf through a remote alone, with the Rocky key"
docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" "$ROCKY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
rm -f /etc/yum.repos.d/*.repo
cat > /etc/yum.repos.d/remote.repo <<EOF
[remote]
name=BaseOS through Stashyard
baseurl=$API/rpm/rpm-baseos/
username=admin
password=$TOKEN
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
EOF
dnf -y -q install dnf-plugins-core >/dev/null || fail "install dnf-plugins-core through the remote"
mkdir /tmp/dl && cd /tmp/dl && dnf -q -y download zip >/dev/null 2>&1 || fail "download zip"
ls /tmp/dl/zip-*.rpm >/dev/null || fail "zip was not downloaded"
rpm -K /tmp/dl/zip-*.rpm | grep -q "digests signatures OK" || fail "zip does not verify"
'

echo "== delete"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/rpm/rpm/el9/hello-stash-$VERSION-1.noarch.rpm")
[ "$code" = 204 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
if curl -fsS -H "Authorization: Bearer $TOKEN" "$API/rpm/rpm-local/repodata/repomd.xml" | grep -o 'repodata/[^"]*primary.xml.gz' | head -1 |
	xargs -I{} curl -fsS -H "Authorization: Bearer $TOKEN" "$API/rpm/rpm-local/{}" | gunzip | grep -q "$VERSION"; then
	echo "FAIL: a deleted package is still listed" >&2
	exit 1
fi
echo "OK"
