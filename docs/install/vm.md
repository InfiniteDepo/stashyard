---
title: "Install on a VM (systemd)"
description: "Install Stashyard on a Linux VM as a systemd service: the release binary, PostgreSQL, configuration, a TLS reverse proxy, upgrades and backups on Debian."
---
# Install on a VM (systemd)

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository that ships as one static binary. This
guide installs it on a Linux VM with systemd, PostgreSQL and a TLS reverse proxy; the same steps on two or more VMs,
with shared storage, give a highly available cluster.

Stashyard is one static binary. On a Linux VM it runs as a systemd service (`deploy/systemd/stashyard.service`)
next to PostgreSQL, behind a reverse proxy that terminates TLS. For high availability, run the same setup on two or
more VMs that share one PostgreSQL and one object store (S3-compatible or Azure Blob) behind a load balancer.

These steps are for Debian 12 or Ubuntu 24.04; other distributions differ only in package names.

## 1. The binary

Download the release archive for your platform from GitHub Releases ([versions and release
assets](../releasing.md); verify it as SECURITY.md shows), build the binary (Go and Node.js, see the README's
Development section), or copy it out of the container image:

```sh
V=2026.12.0                                  # the release, vYYYY.M.N without the v
curl -fLO https://github.com/infinitedepo/stashyard/releases/download/v$V/stashyard_${V}_linux_amd64.tar.gz
tar -xzf stashyard_${V}_linux_amd64.tar.gz stashyard
sudo install -m 0755 stashyard /usr/local/bin/stashyard
# or: make build (writes bin/stashyard)
# or: docker create --name sy ghcr.io/infinitedepo/stashyard:$V && docker cp sy:/usr/local/bin/stashyard . && docker rm sy
stashyard version
```

`go install` does not work for Stashyard releases: the `v2026` tags are calendar versions that Go reads as major
version 2026, which would need a `/v2026` module path ([details](../releasing.md#installing-a-release)).

Container image scanning uses Trivy: the systemd unit runs `/usr/local/bin/trivy` to scan images before they are
served, so install it there (from Trivy's releases or its apt repository). Without it, image scans fail. To turn
image scans off instead, put `STASHYARD_TRIVY_PATH=` in `/etc/stashyard/stashyard.env`, which overrides the unit's
setting (docs/vulnerabilities.md).

## 2. PostgreSQL

```sh
sudo apt-get install -y postgresql
sudo -u postgres psql -c "CREATE ROLE stashyard LOGIN PASSWORD '<a strong password>'"
sudo -u postgres psql -c "CREATE DATABASE stashyard OWNER stashyard"
```

PostgreSQL 14 or newer works. For several Stashyard VMs, use a PostgreSQL server they all reach (managed, or with
its own replication and backups).

## 3. Configuration

```sh
sudo useradd --system --home-dir /var/lib/stashyard --shell /usr/sbin/nologin stashyard
sudo mkdir -p /etc/stashyard
```

`/etc/stashyard/stashyard.yaml` holds settings (docs/configuration.md lists them all):

```yaml
server:
  publicURL: https://registry.example.org
  trustProxyHeaders: true          # the reverse proxy sets X-Forwarded-For
storage:
  type: filesystem                 # one VM; use s3 or azure for several
  filesystem:
    path: /var/lib/stashyard/data
```

`/etc/stashyard/stashyard.env` holds secrets, readable by root only:

```sh
STASHYARD_DATABASE_URL=postgres://stashyard:<password>@localhost:5432/stashyard?sslmode=disable
STASHYARD_SECRETS_KEY=<openssl rand -base64 32>
STASHYARD_ADMIN_PASSWORD=<the initial admin password>
```

```sh
sudo chmod 0600 /etc/stashyard/stashyard.env
```

Back up `STASHYARD_SECRETS_KEY`: stored upstream credentials cannot be read without it.

## 4. The service

```sh
sudo cp deploy/systemd/stashyard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now stashyard
systemctl status stashyard
curl http://localhost:8080/readyz
journalctl -u stashyard -f
```

The unit runs Stashyard as the `stashyard` user with a hardened sandbox: it can write only its state directory
(`/var/lib/stashyard`) and cache directory (`/var/cache/stashyard`, which holds the Trivy database). If you keep
filesystem storage elsewhere, add that path with `sudo systemctl edit stashyard`:

```ini
[Service]
ReadWritePaths=/srv/stashyard
```

On SIGTERM, Stashyard stops taking new requests, reports not ready on `/readyz`, and drains in-flight requests for
`server.shutdownTimeout` (30 seconds by default) before it exits.

## 5. Reverse proxy and TLS

Put nginx (or Caddy, HAProxy) in front for TLS. It must stream request and response bodies, because uploads and
downloads can be many gigabytes:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name registry.example.org;
    ssl_certificate     /etc/ssl/certs/registry.example.org.pem;
    ssl_certificate_key /etc/ssl/private/registry.example.org.key;

    client_max_body_size 0;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_http_version 1.1;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $http_host;
        proxy_set_header Connection "";
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

With several VMs, list each one in an `upstream` block and use `/readyz` for health checks, as
`deploy/compose/nginx.conf` does.

## Upgrades

Replace `/usr/local/bin/stashyard` and run `sudo systemctl restart stashyard`. Migrations run on startup. With
several VMs, upgrade them one at a time behind the load balancer. The old and new versions serve side by side meanwhile:
CI replaces the nodes of a two-node stack one at a time, from the latest release to the new version, under steady
reads and writes through the load balancer, and fails on any failed request (`scripts/ha-upgrade.sh`).

## Backups

Back up PostgreSQL (`pg_dump`, or the server's own backups), then the object store or filesystem storage directory,
plus the secrets key. Back up the database first and storage within `gc.grace` (24 hours by default) after it:
artifacts are stored by content digest, and a blob the database stops referencing is deleted only after that grace
period, so every blob the database backup names is still in the storage backup.
