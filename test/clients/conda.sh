#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client conda tests against the compose stack (make compose-up): a remote of conda-forge, conda install
# through a virtual channel that merges it with a local channel, a package built by hand (as conda-build lays one
# out) and uploaded through the virtual channel (a changed re-upload refused), installed and run, conda through the
# remote alone, and a delete. The upstream is a seeded local channel, or conda-forge with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/conda.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
MINIFORGE=condaforge/miniforge3:latest@sha256:006e761a6dcdb6e19e885c54616cad054c960a1191ce92fdf6fbbb9b34e9a279

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"conda-local","format":"conda","kind":"local"}'
REMOTE=$(remote_of conda conda-upstream https://conda.anaconda.org/conda-forge)
repo "{\"name\":\"conda-remote\",\"format\":\"conda\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"conda","format":"conda","kind":"virtual","virtual":{"members":["conda-local","conda-remote"],"defaultDeploy":"conda-local"}}'

VERSION=1.0.$(date +%s)
# conda takes credentials from the channel URL.
BASE=$(echo "$API" | sed "s|://|://admin:$TOKEN@|")

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e BASE="$BASE" -e UPSTREAM="$UPSTREAM" "$MINIFORGE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
CH=$BASE/conda/conda
if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with zlib 1.3.1"
	# The same bytes on every run, so a rerun uploads the same file again.
	python3 - <<EOF
import io, json, os, tarfile, urllib.request as u
lib = b"zlib stand-in\n"
index = {"name": "zlib", "version": "1.3.1", "build": "h4ab18f5_1", "build_number": 1, "depends": [],
         "subdir": "linux-64", "arch": "x86_64", "platform": "linux", "license": "Zlib", "timestamp": 1716874264000}
paths = {"paths": [{"_path": "share/zlib/README", "path_type": "hardlink", "size_in_bytes": len(lib)}], "paths_version": 1}
files = {"info/index.json": json.dumps(index).encode(), "info/files": b"share/zlib/README\n",
         "info/paths.json": json.dumps(paths).encode(), "share/zlib/README": lib}
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:bz2") as tf:
    for name, data in files.items():
        ti = tarfile.TarInfo(name)
        ti.size, ti.mode, ti.mtime = len(data), 0o644, 1700000000
        tf.addfile(ti, io.BytesIO(data))
u.urlopen(u.Request(os.environ["API"] + "/conda/conda-upstream/zlib-1.3.1-h4ab18f5_1.tar.bz2", data=buf.getvalue(),
                    method="PUT", headers={"Authorization": "Bearer " + os.environ["TOKEN"]}))
EOF
fi
printf "channels: []\nchannel_priority: strict\n" > /root/.condarc

echo "== conda install through the virtual channel"
conda create -q -y -n t --override-channels -c "$CH" zlib >/tmp/create.log 2>&1 || { cat /tmp/create.log; fail "conda create with zlib"; }

echo "== build and upload a package"
build() {
	python3 - "$1" "$2" <<EOF
import io, json, os, sys, tarfile, time
note, out = sys.argv[1], sys.argv[2]
script = ("#!/bin/sh\necho hello from stashyard\n# " + note + "\n").encode()
index = {"name": "hello-stash", "version": os.environ["VERSION"], "build": "0", "build_number": 0, "depends": [],
         "subdir": "noarch", "noarch": "generic", "arch": None, "platform": None, "license": "MIT",
         "timestamp": int(time.time() * 1000)}
paths = {"paths": [{"_path": "bin/hello-stash", "path_type": "hardlink", "size_in_bytes": len(script)}], "paths_version": 1}
files = {"info/index.json": json.dumps(index).encode(), "info/files": b"bin/hello-stash\n",
         "info/paths.json": json.dumps(paths).encode(), "bin/hello-stash": script}
with tarfile.open(out, "w:bz2") as tf:
    for name, data in files.items():
        ti = tarfile.TarInfo(name)
        ti.size, ti.mode, ti.mtime = len(data), 0o755 if name.startswith("bin/") else 0o644, 1700000000
        tf.addfile(ti, io.BytesIO(data))
EOF
}
build first /tmp/hello.tar.bz2
# The image has no curl.
upload() {
	python3 -c "import os, sys, urllib.request as u
req = u.Request(os.environ[\"API\"] + \"/conda/conda/hello-stash-\" + os.environ[\"VERSION\"] + \"-0.tar.bz2\", data=open(sys.argv[1], \"rb\").read(),
                method=\"PUT\", headers={\"Authorization\": \"Bearer \" + os.environ[\"TOKEN\"]})
u.urlopen(req)" "$1" 2>/dev/null
}
upload /tmp/hello.tar.bz2 || fail "upload"
upload /tmp/hello.tar.bz2 || fail "a retried upload was refused"
build changed /tmp/changed.tar.bz2
if upload /tmp/changed.tar.bz2 2>/dev/null; then fail "re-uploading $VERSION with different content was accepted"; fi

echo "== install the uploaded package"
conda search -q --override-channels -c "$CH" "hello-stash==$VERSION" >/dev/null 2>&1 || fail "the package is not listed"
conda install -q -y -n t --override-channels -c "$CH" "hello-stash==$VERSION" >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install hello-stash"; }
[ "$(conda run -n t hello-stash)" = "hello from stashyard" ] || fail "hello-stash did not run"
cmp -s /opt/conda/pkgs/hello-stash-$VERSION-0.tar.bz2 /tmp/hello.tar.bz2 || fail "the downloaded package differs"
'

echo "== conda through the remote alone"
docker run --rm --network host -e BASE="$BASE" "$MINIFORGE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
printf "channels: []\n" > /root/.condarc
conda create -q -y -n r --override-channels -c "$BASE/conda/conda-remote" zlib >/tmp/create.log 2>&1 || { cat /tmp/create.log; fail "conda create through the remote"; }
'

echo "== delete"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/conda/conda/noarch/hello-stash-$VERSION-0.tar.bz2")
[ "$code" = 204 ] || { echo "FAIL: delete: HTTP $code" >&2; exit 1; }
if curl -fsS -H "Authorization: Bearer $TOKEN" "$API/conda/conda-local/noarch/repodata.json" | grep -q "$VERSION"; then
	echo "FAIL: a deleted package is still listed" >&2
	exit 1
fi
echo "OK"
