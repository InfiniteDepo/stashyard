#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Starts PostgreSQL, Garage (S3-compatible) and Azurite (Azure Blob) for integration tests, and prints the
# environment variables the tests read. Usage:
#
#   eval "$(test/services/up.sh)"         # publish ports on localhost
#   NETWORK=name test/services/up.sh      # attach to a docker network instead (containers reachable by name)
#   test/services/up.sh --plain >> "$GITHUB_ENV"   # KEY=VALUE lines without export or quotes
#
# All credentials here are dummy values for throwaway test containers.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
network=${NETWORK:-}
prefix=${PREFIX:-sy}

S3_KEY_ID=GK000000000000000000000001
S3_SECRET=1111111111111111111111111111111111111111111111111111111111111111
BUCKET=stashyard-test

run() {
	local name=$1
	shift
	docker rm -f "$prefix-$name" >/dev/null 2>&1 || true
	if [ -n "$network" ]; then
		docker run -d --name "$prefix-$name" --network "$network" "$@" >/dev/null
	else
		docker run -d --name "$prefix-$name" "$@" >/dev/null
	fi
}

if [ -n "$network" ]; then
	docker network create "$network" >/dev/null 2>&1 || true
	pg_port=() s3_port=() az_port=()
	pg_host="$prefix-pg:5432" s3_host="$prefix-garage:3900" az_host="$prefix-azurite:10000"
else
	pg_port=(-p 127.0.0.1:55432:5432) s3_port=(-p 127.0.0.1:53900:3900) az_port=(-p 127.0.0.1:50000:10000)
	pg_host="127.0.0.1:55432" s3_host="127.0.0.1:53900" az_host="127.0.0.1:50000"
fi

run pg "${pg_port[@]}" -e POSTGRES_USER=stashyard -e POSTGRES_PASSWORD=stashyard -e POSTGRES_DB=stashyard \
	postgres:16-alpine
run garage "${s3_port[@]}" -v "$here/garage.toml:/etc/garage.toml:ro" dxflrs/garage:v2.1.0
run azurite "${az_port[@]}" mcr.microsoft.com/azure-storage/azurite:latest \
	azurite-blob --blobHost 0.0.0.0 --skipApiVersionCheck --loose

# Wait for PostgreSQL.
for _ in $(seq 60); do
	docker exec "$prefix-pg" pg_isready -U stashyard >/dev/null 2>&1 && break
	sleep 1
done

# Configure Garage: single-node layout, a fixed test key and a bucket.
garage() { docker exec "$prefix-garage" /garage "$@"; }
for _ in $(seq 60); do
	node=$(garage node id -q 2>/dev/null | cut -d@ -f1) && [ -n "$node" ] && break
	sleep 1
done
garage layout assign -z dc1 -c 1G "$node" >/dev/null
garage layout apply --version 1 >/dev/null
garage key import --yes -n test "$S3_KEY_ID" "$S3_SECRET" >/dev/null
garage bucket create "$BUCKET" >/dev/null
garage bucket allow --read --write --owner "$BUCKET" --key test >/dev/null

azurite_key="Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

vars=$(cat <<VARS
export STASHYARD_TEST_DATABASE_URL='postgres://stashyard:stashyard@$pg_host/stashyard?sslmode=disable'
export STASHYARD_TEST_S3_ENDPOINT='http://$s3_host'
export STASHYARD_TEST_S3_REGION='garage'
export STASHYARD_TEST_S3_BUCKET='$BUCKET'
export STASHYARD_TEST_S3_ACCESS_KEY_ID='$S3_KEY_ID'
export STASHYARD_TEST_S3_SECRET_ACCESS_KEY='$S3_SECRET'
export STASHYARD_TEST_AZURE_CONNECTION_STRING='DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=$azurite_key;BlobEndpoint=http://$az_host/devstoreaccount1;'
VARS
)
if [ "${1:-}" = "--plain" ]; then
	printf '%s\n' "$vars" | sed -e 's/^export //' -e "s/='\(.*\)'\$/=\1/"
else
	printf '%s\n' "$vars"
fi
