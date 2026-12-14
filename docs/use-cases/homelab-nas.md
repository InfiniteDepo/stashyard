---
title: "Homelab and NAS package cache and registry"
description: "Run Stashyard on a NAS, a homelab server or an arm64 board with Docker Compose: one node, PostgreSQL and local disk, caching Docker Hub, npm and PyPI at home."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Homelab and NAS

Stashyard is a free, Apache-2.0, self-hosted artifact repository that also fits a homelab: one container next to
PostgreSQL, with packages on the local disk. It caches Docker Hub, npm, PyPI, Maven, Go modules and the other public
registries for every machine at home, and hosts your own images and packages. The container image is built for
linux/amd64 and linux/arm64, so it runs on Intel and ARM NAS models and on 64-bit ARM boards.

This page is the short version of a single-node install. For a VM or an LXC container with systemd, a TLS reverse
proxy and backups, see [Install on a VM](../install/vm.md) and [Proxmox VE](../install/proxmox.md); to try a two-node
cluster first, use the [quick start](https://github.com/InfiniteDepo/stashyard#quick-start)'s Docker Compose stack.

## Docker Compose

`docker-compose.yml`:

```yaml
name: stashyard

services:
  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: stashyard
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD in .env}
      POSTGRES_DB: stashyard
    volumes:
      - postgres:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "stashyard"]
      interval: 5s
      timeout: 3s
      retries: 30

  stashyard:
    image: ghcr.io/infinitedepo/stashyard:v2026.12.0
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "8080:8080"
    mem_limit: 1536m                 # Trivy image scans are the memory-hungry part
    environment:
      STASHYARD_DATABASE_URL: postgres://stashyard:${POSTGRES_PASSWORD}@postgres:5432/stashyard?sslmode=disable
      STASHYARD_STORAGE_TYPE: filesystem
      STASHYARD_STORAGE_PATH: /data/blobs
      STASHYARD_TRIVY_CACHE_DIR: /data/trivy
      STASHYARD_PUBLIC_URL: ${STASHYARD_PUBLIC_URL:?set STASHYARD_PUBLIC_URL in .env}
      STASHYARD_ADMIN_USERNAME: admin
      STASHYARD_ADMIN_PASSWORD: ${STASHYARD_ADMIN_PASSWORD:?set STASHYARD_ADMIN_PASSWORD in .env}
      STASHYARD_SECRETS_KEY: ${STASHYARD_SECRETS_KEY:?set STASHYARD_SECRETS_KEY in .env}
      STASHYARD_OSV_FEEDS: npm,PyPI,Maven,Go   # only the ecosystems you use: less to download
    volumes:
      - data:/data

volumes:
  postgres:
  data:
```

`.env` next to it (keep a copy of the secrets key: stored upstream credentials cannot be read without it):

```sh
POSTGRES_PASSWORD=<a strong password>
STASHYARD_ADMIN_PASSWORD=<12 or more characters>
STASHYARD_SECRETS_KEY=<output of: openssl rand -base64 32>
STASHYARD_PUBLIC_URL=https://nas.example.org     # the address your machines use
```

```sh
docker compose up -d
curl http://localhost:8080/readyz
```

Open the public URL, sign in as `admin` and create repositories in the portal, or with the API.

## A cache for the house

```sh
API=https://nas.example.org/api/v1/repositories
curl -u admin:$PASS -X POST $API -d '{"name":"hub","format":"docker","kind":"remote","remote":{"url":"https://registry-1.docker.io"}}'
curl -u admin:$PASS -X POST $API -d '{"name":"npmjs","format":"npm","kind":"remote","remote":{"url":"https://registry.npmjs.org"}}'
curl -u admin:$PASS -X POST $API -d '{"name":"pypi-org","format":"pypi","kind":"remote","remote":{"url":"https://pypi.org"}}'

docker login nas.example.org          # admin, or better an API key
docker pull nas.example.org/hub/alpine:3
```

The portal's **Set me up** tab shows each client's configuration. The Docker CLI wants HTTPS for anything but
`localhost`: put a reverse proxy with a certificate in front (see [VM install](../install/vm.md#5-reverse-proxy-and-tls)),
or list the address under `insecure-registries` on each Docker host.

## Small hardware

- **Memory.** Trivy image scans use the most memory; give the container at least 1.5 GB if you cache large images,
  or set `STASHYARD_TRIVY_PATH=` (empty) to turn image scans off. Package checks against OSV advisories stay on.
- **ARM.** The arm64 image runs on 64-bit ARM hosts. ARM hardware is not part of CI, so report any problem you find.
- **Backups.** Back up the PostgreSQL and data volumes together, and the `.env` file. Stop the stack first, or dump
  the database with `docker compose exec postgres pg_dump -U stashyard stashyard > stashyard.sql`.
- **Cleanup.** [Cleanup rules](../cleanup.md) keep caches from filling the disk.

Proxmox users can run the same setup in an LXC container or a VM: see [Proxmox VE](../install/proxmox.md).
