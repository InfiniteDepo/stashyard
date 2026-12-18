#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Hugging Face tests against the compose stack (make compose-up), with the hf CLI and huggingface_hub:
# a model (a small file and a large one, through the LFS batch API) uploaded with hf upload (Xet off) through a virtual
# repository (twice: an unchanged upload succeeds), downloaded with hf download and hf_hub_download, a dataset
# uploaded and downloaded, a model from the upstream through the remote alone (checked against the upstream's
# SHA-256), and a delete. The upstream is a local repository seeded with hf-internal-testing/tiny-random-bert (a
# small config.json and pytorch_model.bin of its own), or huggingface.co with STASHYARD_CLIENT_UPSTREAM=live
# (test/clients/upstream.sh).
#
#   test/clients/huggingface.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
PYTHON=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
HUB=huggingface_hub==2.7.0

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
. "$(dirname "$0")/upstream.sh"
repo '{"name":"hf-local","format":"huggingface","kind":"local"}'
REMOTE=$(remote_of huggingface hf-upstream https://huggingface.co)
repo "{\"name\":\"hf-remote\",\"format\":\"huggingface\",\"kind\":\"remote\",\"remote\":$REMOTE}"
repo '{"name":"hfs","format":"huggingface","kind":"virtual","virtual":{"members":["hf-local","hf-remote"],"defaultDeploy":"hf-local"}}'

NAME=stash-tiny-$(date +%s)

docker run --rm --network host -e API="$API" -e HF_TOKEN="$TOKEN" -e NAME="$NAME" -e HUB="$HUB" -e UPSTREAM="$UPSTREAM" "$PYTHON" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
pip install -q --root-user-action=ignore "$HUB" >/tmp/pip.log 2>&1 || { cat /tmp/pip.log; fail "pip install"; }
export HF_ENDPOINT="$API/huggingface/hfs" HF_HUB_DISABLE_TELEMETRY=1 HF_HUB_DISABLE_PROGRESS_BARS=1 HF_HOME=/tmp/hf

echo "== hf auth whoami"
hf auth whoami >/tmp/whoami.log 2>&1 || { cat /tmp/whoami.log; fail "whoami"; }

echo "== hf upload (a small and a large file)"
# Stashyard takes large files through the Git LFS batch API, not Xet storage: huggingface_hub 2 uploads folders
# through Xet whenever hf_xet is installed, unless HF_HUB_DISABLE_XET is set. Downloads need no setting.
mkdir -p /tmp/model && cd /tmp/model
echo "{\"model_type\":\"bert\",\"hidden_size\":32}" > config.json
head -c 11000000 /dev/urandom > weights.bin
HF_HUB_DISABLE_XET=1 hf upload "corp/$NAME" /tmp/model . >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "hf upload"; }
HF_HUB_DISABLE_XET=1 hf upload "corp/$NAME" /tmp/model . >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "hf upload again"; }

echo "== hf download and hf_hub_download"
hf download "corp/$NAME" --local-dir /tmp/dl >/tmp/download.log 2>&1 || { cat /tmp/download.log; fail "hf download"; }
cmp /tmp/model/config.json /tmp/dl/config.json || fail "config.json differs"
cmp /tmp/model/weights.bin /tmp/dl/weights.bin || fail "weights.bin differs"
python - <<EOF || fail "hf_hub_download"
import filecmp
from huggingface_hub import HfApi, hf_hub_download
p = hf_hub_download("corp/$NAME", "weights.bin")
assert filecmp.cmp(p, "/tmp/model/weights.bin", shallow=False), "weights.bin differs"
info = HfApi().model_info("corp/$NAME", files_metadata=True)
files = {s.rfilename: s for s in info.siblings}
assert set(files) == {"config.json", "weights.bin"}, files
assert files["weights.bin"].lfs is not None and files["weights.bin"].size == 11000000, files["weights.bin"]
EOF

echo "== a dataset"
mkdir -p /tmp/data && printf "a,b\n1,2\n" > /tmp/data/train.csv
HF_HUB_DISABLE_XET=1 hf upload "corp/$NAME-data" /tmp/data . --repo-type dataset >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "hf upload dataset"; }
hf download "corp/$NAME-data" train.csv --repo-type dataset --local-dir /tmp/dldata >/tmp/download.log 2>&1 ||
	{ cat /tmp/download.log; fail "hf download dataset"; }
cmp /tmp/data/train.csv /tmp/dldata/train.csv || fail "train.csv differs"

if [ "$UPSTREAM" = hermetic ]; then
	echo "== seed the upstream with hf-internal-testing/tiny-random-bert"
	# pytorch_model.bin is binary, so it is uploaded as a large file (LFS), as on the Hub. The same files on every
	# run: a rerun is an unchanged upload.
	mkdir -p /tmp/seed
	echo "{\"model_type\":\"bert\",\"hidden_size\":32}" > /tmp/seed/config.json
	python -c "open(\"/tmp/seed/pytorch_model.bin\", \"wb\").write(bytes(range(256)) * 64)"
	HF_ENDPOINT="$API/huggingface/hf-upstream" HF_HUB_DISABLE_XET=1 hf upload hf-internal-testing/tiny-random-bert /tmp/seed . \
		>/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "seed the upstream"; }
fi

echo "== a model from the upstream through the remote alone"
rm -rf /tmp/hf/hub
HF_ENDPOINT="$API/huggingface/hf-remote" python - <<EOF || fail "download from the remote"
import hashlib
from huggingface_hub import HfApi, snapshot_download
repo = "hf-internal-testing/tiny-random-bert"
info = HfApi().model_info(repo, files_metadata=True)
path = snapshot_download(repo, allow_patterns=["config.json", "pytorch_model.bin"])
sibs = {s.rfilename: s for s in info.siblings}
assert sibs["pytorch_model.bin"].lfs is not None, sibs
for name in ["config.json", "pytorch_model.bin"]:
    data = open(path + "/" + name, "rb").read()
    s = sibs[name]
    if s.lfs:
        assert hashlib.sha256(data).hexdigest() == s.lfs.sha256, name
    else:
        assert hashlib.sha1(b"blob %d\\0" % len(data) + data).hexdigest() == s.blob_id, name
EOF

echo "== delete"
python - <<EOF || fail "delete_repo"
from huggingface_hub import HfApi
from huggingface_hub.errors import RepositoryNotFoundError
api = HfApi()
api.delete_repo("corp/$NAME")
api.delete_repo("corp/$NAME-data", repo_type="dataset")
try:
    api.model_info("corp/$NAME")
except RepositoryNotFoundError:
    pass
else:
    raise SystemExit("the deleted repository is still served")
EOF
'
echo OK
