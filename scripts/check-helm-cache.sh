#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks how the Helm chart renders the blob disk cache (storage.cache, docs/configuration.md#blob-disk-cache): off
# by default; on, its environment, mount and volume for each volume type (emptyDir on disk and in memory, a generic
# ephemeral volume from a StorageClass, a hostPath); and the values it refuses. With --server, each rendered variant
# is also validated by the cluster kubectl points at (kubectl apply --dry-run=server), as the CI job does once kind
# is up. Needs helm (and kubectl with --server). Usage: scripts/check-helm-cache.sh [--server] [chart dir]
set -euo pipefail

server=0
if [ "${1:-}" = --server ]; then
	server=1
	shift
fi
chart=${1:-deploy/helm/stashyard}
render() {
	helm template t "$chart" -f "$chart/ci/kind-values.yaml" --show-only templates/deployment.yaml "$@"
}
fail=0
expect() { # expect <what> <rendered> <fixed string> <count>
	local n
	n=$(grep -cF -- "$3" <<<"$2" || true)
	if [ "$n" != "$4" ]; then
		echo "FAIL: $1: \"$3\" appears $n times, want $4" >&2
		fail=1
	fi
}
validate() { # validate <what> <rendered>
	if [ "$server" = 1 ] && ! kubectl apply --dry-run=server -f - <<<"$2" >/dev/null; then
		echo "FAIL: $1: the cluster refuses the rendered Deployment" >&2
		fail=1
	fi
}
refuses() { # refuses <what> <message part> <helm args...>
	local what=$1 msg=$2 out
	shift 2
	if out=$(render "$@" 2>&1); then
		echo "FAIL: $what: rendered, want an error" >&2
		fail=1
	elif ! grep -qF -- "$msg" <<<"$out"; then
		echo "FAIL: $what: error without \"$msg\": $out" >&2
		fail=1
	fi
}
on=(--set storage.cache.enabled=true --set storage.cache.maxSize=1GiB)

out=$(render --set storage.cache.enabled=false)
expect "off: no cache settings" "$out" "STASHYARD_BLOB_CACHE" 0
expect "off: no cache volume" "$out" "blob-cache" 0

out=$(render "${on[@]}" --set storage.cache.volume.emptyDir.sizeLimit=)
expect "emptyDir: path" "$out" "- name: STASHYARD_BLOB_CACHE_PATH" 1
expect "emptyDir: path value" "$out" 'value: "/var/cache/stashyard"' 1
expect "emptyDir: size" "$out" 'value: "1GiB"' 1
expect "emptyDir: mount and volume" "$out" "name: blob-cache" 2
expect "emptyDir: mounted at the path" "$out" "mountPath: /var/cache/stashyard" 1
expect "emptyDir: an empty emptyDir (with /tmp's and the cache's)" "$out" "emptyDir: {}" 3
validate "emptyDir" "$out"

out=$(render "${on[@]}" --set storage.cache.volume.emptyDir.medium=Memory --set storage.cache.volume.emptyDir.sizeLimit=2Gi)
expect "emptyDir in memory: medium" "$out" "medium: Memory" 1
expect "emptyDir in memory: sizeLimit" "$out" "sizeLimit: 2Gi" 1
validate "emptyDir in memory" "$out"

out=$(render "${on[@]}" --set storage.cache.volume.type=ephemeral --set storage.cache.volume.ephemeral.size=2Gi \
	--set storage.cache.volume.ephemeral.storageClassName=standard)
expect "ephemeral: a claim template" "$out" "volumeClaimTemplate:" 1
expect "ephemeral: its StorageClass" "$out" "storageClassName: standard" 1
expect "ephemeral: its size" "$out" "storage: 2Gi" 1
expect "ephemeral: ReadWriteOnce" "$out" "- ReadWriteOnce" 1
validate "ephemeral" "$out"

out=$(render "${on[@]}" --set storage.cache.volume.type=hostPath --set storage.cache.volume.hostPath.path=/mnt/stashyard-cache)
expect "hostPath: its path" "$out" "path: /mnt/stashyard-cache" 1
expect "hostPath: its type" "$out" "type: DirectoryOrCreate" 1
validate "hostPath" "$out"

out=$(render "${on[@]}" --set storage.cache.path=/cache)
expect "path: mounted where set" "$out" "mountPath: /cache" 1
expect "path: passed on" "$out" 'value: "/cache"' 1

refuses "no maxSize" "storage.cache.maxSize" "${on[@]}" --set storage.cache.maxSize=
refuses "an unknown volume type" "storage.cache.volume.type must be" "${on[@]}" --set storage.cache.volume.type=nfs
refuses "ephemeral without a size" "ephemeral.size" "${on[@]}" --set storage.cache.volume.type=ephemeral
refuses "hostPath without a path" "hostPath.path" "${on[@]}" --set storage.cache.volume.type=hostPath
refuses "the path /tmp" "storage.cache.path must be" "${on[@]}" --set storage.cache.path=/tmp
refuses "a relative path" "storage.cache.path must be" "${on[@]}" --set storage.cache.path=cache

# With filesystem storage, the cache and the storage directory must not overlap, either way (the server refuses
# that too). With an object store, storage.filesystem.path means nothing, so /data is a fine cache path.
fs=(--set azurite.enabled=false --set storage.type=filesystem --set replicaCount=1)
refuses "filesystem: the cache inside the storage path" "must not be inside storage.filesystem.path" "${on[@]}" "${fs[@]}" \
	--set storage.cache.path=/data/cache
refuses "filesystem: the cache at the storage path" "must not be inside storage.filesystem.path" "${on[@]}" "${fs[@]}" \
	--set storage.cache.path=/data/
refuses "filesystem: the storage path inside the cache" "must not be inside storage.filesystem.path" "${on[@]}" "${fs[@]}" \
	--set storage.filesystem.path=/var/cache/stashyard/blobs
out=$(render "${on[@]}" "${fs[@]}" --set storage.cache.path=/data2)
expect "filesystem: a sibling of the storage path" "$out" "mountPath: /data2" 1
out=$(render "${on[@]}" --set storage.cache.path=/data)
expect "azure: /data is a cache path like any other" "$out" "mountPath: /data" 1

if [ "$fail" = 1 ]; then
	exit 1
fi
echo "helm blob cache: ok"
