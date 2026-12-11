#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# CI only: pull Docker Hub images through Google's mirror (mirror.gcr.io), since Docker Hub's token service fails
# often enough to fail runs. Adds the mirror to the Docker daemon's configuration (keeping the rest of it) and
# restarts the daemon. The daemon falls back to Docker Hub for an image the mirror does not have.
set -eu
f=/etc/docker/daemon.json
if sudo test -s "$f"; then cfg=$(sudo cat "$f"); else cfg='{}'; fi
printf '%s' "$cfg" | jq '. + {"registry-mirrors": ["https://mirror.gcr.io"]}' | sudo tee "$f" >/dev/null
sudo systemctl restart docker
docker info --format 'registry mirrors: {{.RegistryConfig.Mirrors}}'
