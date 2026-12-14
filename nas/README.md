# Stashyard on a UGREEN NAS, reached over Tailscale

## Deploy (UGREEN Docker app → Project → Create, or SSH)

1. Create a folder, e.g. `/volume1/docker/stashyard`, and put `docker-compose.yml` and `.env` (from
   `.env.example`) in it. Fill in `.env`; generate the key with `openssl rand -base64 32` and keep a copy.
2. In the UGREEN Docker app: **Project → Create**, pick that folder (it reads `docker-compose.yml`), and start
   it. Over SSH: `cd /volume1/docker/stashyard && docker compose up -d`.
3. Check it: `curl http://localhost:8080/readyz` on the NAS should report `"database":"ok"`.

The image is multi-arch (amd64 and arm64), so it runs on Intel and ARM UGREEN models.

## Reach it over Tailscale

How depends on how your Tailscale container is networked:

- **Host networking** (`network_mode: host`, the usual setup on a NAS): nothing else to do. Open
  `http://<nas-tailscale-name>:8080` from any device on your tailnet. Set `STASHYARD_PUBLIC_URL` to that address.
- **Its own network** (userspace mode, no host networking): let Tailscale proxy to the NAS port. In the
  Tailscale container run `tailscale serve --bg http://<nas-lan-ip>:8080`. That serves
  `https://<nas-name>.<tailnet>.ts.net` with a real certificate (turn on HTTPS certificates in the Tailscale admin
  console first). Then set `STASHYARD_PUBLIC_URL` to that https URL.

HTTPS (via `tailscale serve`) is worth it if you will use Docker: the Docker CLI refuses plain-http registries
unless each client lists the address under `insecure-registries`.

## First steps

Sign in at the public URL as `admin`. Then, for example, a Docker Hub cache:

```sh
curl -u admin:$PASS -X POST $URL/api/v1/repositories \
  -d '{"name":"dockerhub","format":"docker","kind":"remote","remote":{"url":"https://registry-1.docker.io"}}'
docker login <nas-name>.<tailnet>.ts.net      # admin, or an API key
docker pull <nas-name>.<tailnet>.ts.net/dockerhub/alpine:3.20
```

The portal's repository page shows a "Set me up" snippet for each format (npm, PyPI, Maven, Go and so on).

## Backups

Back up the `postgres` and `data` volumes together, plus your `.env` (the secrets key). Stop the stack first,
or dump PostgreSQL with `docker compose exec postgres pg_dump -U stashyard stashyard > stashyard.sql`.
