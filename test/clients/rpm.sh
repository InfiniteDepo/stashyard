#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client dnf tests against the compose stack (make compose-up): remotes of the Rocky Linux 9 BaseOS and
# AppStream repositories (their repomd.xml signatures checked against the Rocky key stored as the remotes' trusted
# keyring), dnf install through a virtual repository that merges and re-signs their metadata with its own key, a
# package built with rpmbuild and uploaded through the virtual repository (a changed re-upload refused), installed
# and run, dnf through a remote alone with the Rocky key, and a delete. The upstreams are the Rocky mirror with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh); by default two local repositories that sign their own
# metadata (their keys are the remotes' trusted keyrings), seeded with stand-ins for zip 3.0-35.el9 (BaseOS) and
# jq 1.6-17.el9 (AppStream) signed with a throwaway key (kept in the generic repository rpm-upstream-keys for
# reruns), installed through the virtual repository and through a remote alone. rpm-build, rpm-sign and
# dnf-plugins-core, which the test itself needs, then come from the Rocky mirror directly.
#
#   test/clients/rpm.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
ROCKY=rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
MIRROR=https://dl.rockylinux.org/pub/rocky/9
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"rpm-local","format":"rpm","kind":"local"}'
REMOTE=$(remote_of rpm rpm-upstream-baseos "$MIRROR/BaseOS/x86_64/os")
repo "{\"name\":\"rpm-baseos\",\"format\":\"rpm\",\"kind\":\"remote\",\"remote\":$REMOTE}"
REMOTE=$(remote_of rpm rpm-upstream-appstream "$MIRROR/AppStream/x86_64/os")
repo "{\"name\":\"rpm-appstream\",\"format\":\"rpm\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"rpm","format":"rpm","kind":"virtual","virtual":{"members":["rpm-local","rpm-baseos","rpm-appstream"],"defaultDeploy":"rpm-local"}}'

if live; then
	# What the remote leg installs through the virtual repository and the remote alone, and the remote's keys.
	PACKAGES="rpm-build dnf-plugins-core" REMOTE_PACKAGE=dnf-plugins-core GPGKEY=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
else
	PACKAGES="zip jq" REMOTE_PACKAGE=zip GPGKEY="file:///work/upstream-baseos.asc file:///work/seed.asc"
	repo '{"name":"rpm-upstream-keys","format":"generic","kind":"local"}'
	if ! curl -fsS -o "$WORK/seed.asc" -H "Authorization: Bearer $TOKEN" "$API/generic/rpm-upstream-keys/seed.asc" 2>/dev/null; then
		echo "== seed the upstreams with zip 3.0-35.el9 and jq 1.6-17.el9"
		# rpm-build and rpm-sign from the Rocky mirror itself: they build and sign the stand-ins.
		docker run --rm -e IDS="$HOST_IDS" -v "$WORK:/out" "$ROCKY" sh -eu -c '
dnf -y -q install rpm-build rpm-sign gnupg2 >/dev/null
gpg --batch --passphrase "" --quick-gen-key "Stashyard client tests <owner@example.com>" rsa2048 sign never 2>/dev/null
gpg --armor --export owner@example.com > /out/seed.asc
mkdir -p /root/rpmbuild/SPECS
for p in zip:3.0:35.el9 jq:1.6:17.el9; do
	IFS=: read -r name version release <<EOF
$p
EOF
	cat > /root/rpmbuild/SPECS/$name.spec <<EOF
Name: $name
Version: $version
Release: $release
Summary: stands in for $name in the dnf client tests
License: MIT
BuildArch: noarch
%description
Stands in for $name in the dnf client tests.
%install
mkdir -p %{buildroot}/usr/share/$name-stand-in
echo "$name stand-in" > %{buildroot}/usr/share/$name-stand-in/README
%files
/usr/share/$name-stand-in/README
EOF
	rpmbuild -bb /root/rpmbuild/SPECS/$name.spec >/tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }
	rpmsign --define "_gpg_name owner@example.com" --addsign /root/rpmbuild/RPMS/noarch/$name-$version-$release.noarch.rpm >/dev/null
	cp /root/rpmbuild/RPMS/noarch/$name-$version-$release.noarch.rpm /out/$name.rpm
done
chown "$IDS" /out/seed.asc /out/*.rpm
'
		for p in baseos:zip appstream:jq; do
			code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/${p#*:}.rpm" \
				"$API/rpm/rpm-upstream-${p%:*}/Packages/${p#*:}.rpm")
			case $code in 2*) ;; *) echo "FAIL: seed ${p#*:}: HTTP $code" >&2; exit 1 ;; esac
		done
		code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/seed.asc" \
			"$API/generic/rpm-upstream-keys/seed.asc")
		case $code in 2*) ;; *) echo "FAIL: keep the seed key: HTTP $code" >&2; exit 1 ;; esac
	fi
fi

echo "== the remotes' trusted keyring and the virtual repository's key"
for r in baseos appstream; do
	if live; then
		docker run --rm "$ROCKY" cat /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 > "$WORK/upstream-$r.asc"
	else
		curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/upstream-$r.asc" "$API/rpm/rpm-upstream-$r/repodata/repomd.xml.key"
	fi
	code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/upstream-$r.asc" "$API/rpm/rpm-$r/trusted.gpg")
	[ "$code" = 204 ] || { echo "FAIL: store the trusted keyring of $r: HTTP $code" >&2; exit 1; }
done
curl -fsS -H "Authorization: Bearer $TOKEN" -o "$WORK/stash.asc" "$API/rpm/rpm/repodata/repomd.xml.key"

VERSION=1.0.$(date +%s)

docker run --rm --network host -v "$WORK/stash.asc:/etc/pki/rpm-gpg/stash.asc:ro" \
	-e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e PACKAGES="$PACKAGES" -e UPSTREAM="$UPSTREAM" "$ROCKY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
if [ "$UPSTREAM" = hermetic ]; then
	dnf -y -q install rpm-build dnf-plugins-core >/dev/null || fail "install rpm-build and dnf-plugins-core from the Rocky mirror"
fi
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
dnf -y -q install $PACKAGES >/dev/null || fail "install $PACKAGES"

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

echo "== dnf through a remote alone, with the upstream's key"
docker run --rm --network host -v "$WORK:/work:ro" -e API="$API" -e TOKEN="$TOKEN" -e GPGKEY="$GPGKEY" \
	-e REMOTE_PACKAGE="$REMOTE_PACKAGE" -e UPSTREAM="$UPSTREAM" "$ROCKY" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
if [ "$UPSTREAM" = hermetic ]; then
	dnf -y -q install dnf-plugins-core >/dev/null || fail "install dnf-plugins-core from the Rocky mirror"
fi
rm -f /etc/yum.repos.d/*.repo
cat > /etc/yum.repos.d/remote.repo <<EOF
[remote]
name=BaseOS through Stashyard
baseurl=$API/rpm/rpm-baseos/
username=admin
password=$TOKEN
gpgcheck=1
repo_gpgcheck=1
gpgkey=$GPGKEY
EOF
dnf -y -q install $REMOTE_PACKAGE >/dev/null || fail "install $REMOTE_PACKAGE through the remote"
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
