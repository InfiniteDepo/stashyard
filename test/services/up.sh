#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Starts PostgreSQL, Garage (S3-compatible), MinIO (S3-compatible, for export targets), Azurite (Azure Blob),
# OpenLDAP and Mailpit (an SMTP sink with an HTTP API) for integration tests, and prints the environment variables
# the tests read. Usage:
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
LDAP_ADMIN_PASSWORD=admin-test-password
MINIO_USER=minio-test-user
MINIO_PASSWORD=minio-test-password

# Pinned by digest. MinIO publishes no community images any more (ADR 0009); Chainguard's build is public.
MINIO_IMAGE=cgr.dev/chainguard/minio@sha256:8f5871e8b468f4495c6c25abd7823e8b41dd8e74eb3c6befc0447a22bcb24ad5
AZURITE_IMAGE=mcr.microsoft.com/azure-storage/azurite@sha256:c26024d62bf4a5b88a40968afd217234c00e1fc9a4790dc6105d1ca7979f6eec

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
	pg_port=() s3_port=() az_port=() ldap_port=() mail_port=() minio_port=()
	pg_host="$prefix-pg:5432" s3_host="$prefix-garage:3900" az_host="$prefix-azurite:10000" minio_host="$prefix-minio:9000"
	ldap_host="$prefix-ldap:389" smtp_host="$prefix-mail:1025" mailpit_host="$prefix-mail:8025"
else
	pg_port=(-p 127.0.0.1:55432:5432) s3_port=(-p 127.0.0.1:53900:3900) az_port=(-p 127.0.0.1:50000:10000)
	ldap_port=(-p 127.0.0.1:50389:389) mail_port=(-p 127.0.0.1:51025:1025 -p 127.0.0.1:58025:8025)
	minio_port=(-p 127.0.0.1:59000:9000)
	pg_host="127.0.0.1:55432" s3_host="127.0.0.1:53900" az_host="127.0.0.1:50000" minio_host="127.0.0.1:59000"
	ldap_host="127.0.0.1:50389" smtp_host="127.0.0.1:51025" mailpit_host="127.0.0.1:58025"
fi

run pg "${pg_port[@]}" -e POSTGRES_USER=stashyard -e POSTGRES_PASSWORD=stashyard -e POSTGRES_DB=stashyard \
	postgres:16-alpine
run garage "${s3_port[@]}" -v "$here/garage.toml:/etc/garage.toml:ro" dxflrs/garage:v2.1.0
run minio "${minio_port[@]}" -e MINIO_ROOT_USER="$MINIO_USER" -e MINIO_ROOT_PASSWORD="$MINIO_PASSWORD" \
	"$MINIO_IMAGE" server /tmp/data --address :9000
run azurite "${az_port[@]}" "$AZURITE_IMAGE" \
	azurite-blob --blobHost 0.0.0.0 --skipApiVersionCheck --loose
run ldap "${ldap_port[@]}" -e LDAP_ORGANISATION=Example -e LDAP_DOMAIN=example.org \
	-e LDAP_ADMIN_PASSWORD="$LDAP_ADMIN_PASSWORD" osixia/openldap:1.5.0
run mail "${mail_port[@]}" axllent/mailpit:v1.27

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

# Wait for MinIO (the tests create their own buckets).
for _ in $(seq 60); do
	docker logs "$prefix-minio" 2>&1 | grep -q '^API:' && break
	sleep 1
done

# Wait for OpenLDAP (the tests seed their own entries).
for _ in $(seq 60); do
	docker exec "$prefix-ldap" ldapsearch -x -H ldap://localhost -b dc=example,dc=org \
		-D cn=admin,dc=example,dc=org -w "$LDAP_ADMIN_PASSWORD" -s base >/dev/null 2>&1 && break
	sleep 1
done

azurite_key="Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

vars=$(cat <<VARS
export STASHYARD_TEST_DATABASE_URL='postgres://stashyard:stashyard@$pg_host/stashyard?sslmode=disable'
export STASHYARD_TEST_S3_ENDPOINT='http://$s3_host'
export STASHYARD_TEST_S3_REGION='garage'
export STASHYARD_TEST_S3_BUCKET='$BUCKET'
export STASHYARD_TEST_S3_ACCESS_KEY_ID='$S3_KEY_ID'
export STASHYARD_TEST_S3_SECRET_ACCESS_KEY='$S3_SECRET'
export STASHYARD_TEST_MINIO_ENDPOINT='http://$minio_host'
export STASHYARD_TEST_MINIO_ACCESS_KEY_ID='$MINIO_USER'
export STASHYARD_TEST_MINIO_SECRET_ACCESS_KEY='$MINIO_PASSWORD'
export STASHYARD_TEST_AZURE_CONNECTION_STRING='DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=$azurite_key;BlobEndpoint=http://$az_host/devstoreaccount1;'
export STASHYARD_TEST_LDAP_URL='ldap://$ldap_host'
export STASHYARD_TEST_LDAP_ADMIN_DN='cn=admin,dc=example,dc=org'
export STASHYARD_TEST_LDAP_ADMIN_PASSWORD='$LDAP_ADMIN_PASSWORD'
export STASHYARD_TEST_LDAP_BASE_DN='dc=example,dc=org'
export STASHYARD_TEST_SMTP_ADDR='$smtp_host'
export STASHYARD_TEST_MAILPIT_URL='http://$mailpit_host'
VARS
)
if [ "${1:-}" = "--plain" ]; then
	printf '%s\n' "$vars" | sed -e 's/^export //' -e "s/='\(.*\)'\$/=\1/"
else
	printf '%s\n' "$vars"
fi
