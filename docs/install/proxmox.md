---
title: "Install on Proxmox VE"
description: "Run Stashyard on Proxmox VE in an LXC container or a VM: the systemd setup, a proof-of-concept layout, high availability across Proxmox hosts and backups."
---
# Install on Proxmox VE

On Proxmox VE, run Stashyard in an LXC container or in a VM. Either way, the setup inside the guest is the systemd
setup from docs/install/vm.md. This page covers what differs on Proxmox.

## A container or a VM

| | LXC container | VM |
| --- | --- | --- |
| Overhead | Lowest | A kernel per VM |
| Setup | Debian 12 template, `nesting=1` | Any distribution |
| Kubernetes | No | Yes (with the Helm chart, docs/install/kubernetes-aks.md) |

An unprivileged LXC container is enough for most installations.

## LXC container

Create an unprivileged Debian 12 container with nesting turned on. The systemd unit's sandbox (private `/tmp`,
read-only system directories) needs nesting, or the service fails to start with `status=226/NAMESPACE`:

```sh
pveam update
pveam download local debian-12-standard_12.12-1_amd64.tar.zst
pct create 120 local:vztmpl/debian-12-standard_12.12-1_amd64.tar.zst \
  --hostname stashyard --unprivileged 1 --features nesting=1 \
  --cores 2 --memory 4096 --swap 0 \
  --rootfs local-lvm:16 \
  --mp0 local-lvm:200,mp=/var/lib/stashyard \
  --net0 name=eth0,bridge=vmbr0,ip=192.0.2.20/24,gw=192.0.2.1 \
  --onboot 1
pct start 120
pct enter 120
```

Use the template version `pveam available --section system` lists. The `mp0` mount point holds filesystem storage
(sized for your artifacts) separately from the root disk, so it can grow on its own and be excluded from or included
in backups as you choose.

Inside the container, follow docs/install/vm.md: install PostgreSQL (or point at an existing server), the binary,
the configuration and the systemd unit. With the mount point above, filesystem storage at
`/var/lib/stashyard/data` is already writable by the unit.

## VM

Create a VM with a cloud image or an installer ISO (2 vCPUs and 4 GiB of memory to start, a separate disk for
artifacts), then follow docs/install/vm.md. Enable the QEMU guest agent so Proxmox can shut the VM down cleanly: a
clean shutdown lets Stashyard drain requests.

## Proof-of-concept layout

A small high-availability setup on one Proxmox host, before moving to Azure (AKS or VMs), uses five guests:

| Guest | Role | Example address |
| --- | --- | --- |
| `sy-pg` | PostgreSQL 16 | 192.0.2.21 |
| `sy-s3` | S3-compatible object store (Garage) | 192.0.2.22 |
| `sy-app-1`, `sy-app-2` | Stashyard (docs/install/vm.md) | 192.0.2.23, 192.0.2.24 |
| `sy-lb` | nginx with TLS, load balancing the two app guests | 192.0.2.20 |

Both app guests use the same settings: `STASHYARD_DATABASE_URL` pointing at `sy-pg` (allow them in its
`pg_hba.conf`), `storage.type: s3` with the bucket on `sy-s3` (`endpoint: http://192.0.2.22:3900`,
`usePathStyle: true`, and the bucket's access key), the same `STASHYARD_SECRETS_KEY`, and a distinct
`STASHYARD_NODE_ID` each. On `sy-lb`, use the server block from docs/install/vm.md with an upstream of both app
guests:

```nginx
upstream stashyard {
    server 192.0.2.23:8080 max_fails=1 fail_timeout=5s;
    server 192.0.2.24:8080 max_fails=1 fail_timeout=5s;
    keepalive 32;
}
# in the server block: proxy_pass http://stashyard;
#                      proxy_connect_timeout 500ms;  # one request per fail_timeout waits this for a dead node
#                      proxy_next_upstream error timeout;   # not http_502: an upstream registry error is not a dead node
```

Stopping either app guest (`pct shutdown 123`) leaves the registry serving through the other: this is what the HA
tests check with the docker compose stack (deploy/compose).

## High availability

Several Stashyard guests need shared storage that every node reaches: an S3-compatible object store (Garage, Ceph
RGW or MinIO) or Azure Blob, and one PostgreSQL. Run each Stashyard guest on a different Proxmox node and put a load
balancer in front (docs/install/vm.md, "Reverse proxy and TLS"). Filesystem storage on a shared mount works too, but
only if the mount is a real shared filesystem (CephFS, NFS): local disks are not shared between guests.

Proxmox HA (restarting a guest on another node) and several Stashyard nodes complement each other: Proxmox HA brings a
failed guest back, while several nodes keep serving during the restart. [High availability](../ha.md) covers the failure modes and a
PostgreSQL that fails over (Patroni).

## Backups

Proxmox backups (vzdump) of a guest that runs PostgreSQL locally are crash-consistent. For a clean restore point,
also schedule `pg_dump` inside the guest, or use the `stop` or `snapshot` backup mode with the guest agent. The secrets
key in `/etc/stashyard/stashyard.env` is part of the guest backup; keep a copy elsewhere too.
