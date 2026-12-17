---
title: "Run Stashyard as your cluster's registry"
description: "Serve a Kubernetes cluster's images from the Stashyard inside it without a deadlock: external bootstrap images, spread replicas, safe upgrades and recovery."
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Run Stashyard as your cluster's registry

Stashyard often caches Docker Hub and serves a team's own images to the Kubernetes cluster it runs in (see
[Docker Hub rate-limit cache](../use-cases/docker-hub-cache.md)). That works well, with one trap: the cluster then
needs Stashyard to start pods, and Stashyard is one of those pods. This page shows how to keep that loop from
locking a cluster up, and how to get out of it if it happens.

## The circular dependency

A node pulls an image when it starts a pod whose image it does not hold yet. That happens far more often than
deployments:

- **Node upgrades and node image upgrades** replace every node. The new nodes hold no images, so every pod
  rescheduled onto them pulls its image again.
- **Autoscaling and node repairs** add empty nodes at any time.
- **Stashyard's own pods** move during those same events: drained from an old node, they must start on a new one.

If Stashyard's own image, or the image of anything Stashyard needs to serve (its PostgreSQL, the ingress controller
in front of it, cert-manager for its certificate, the CSI driver for its volumes, the CNI), is pulled through
Stashyard, then losing every Stashyard replica at once means none of them can start again: the image they need is
only reachable through themselves. Pods sit in `ImagePullBackOff`, and every other workload pulling through
Stashyard follows. Nothing recovers on its own.

Three rules prevent it.

## Rule 1: bootstrap images never come through Stashyard

Pull every image on the path to a working Stashyard from a registry outside the cluster, pinned by digest:

| Component | Pull it from |
| --- | --- |
| Stashyard (`image.repository`) | `ghcr.io/infinitedepo/stashyard`, or a copy in your cloud registry |
| The chart's `wait-for-postgresql` init container (`postgresql.image`, used even with an external database) | its publisher's registry, or your cloud registry |
| PostgreSQL, if it runs in the cluster, and the chart's bundled Azurite (`azurite.image`) or MinIO (`minio.image`) if enabled | their publishers' registries, or your cloud registry |
| The ingress controller, cert-manager, external-dns | their publishers' registries, or your cloud registry |
| CNI, CSI drivers, CoreDNS, kube-proxy, other `kube-system` images | the cloud provider's registry (MCR on AKS, the EKS registries on EKS), as the platform installs them |
| The pause (sandbox) image | the provider's registry, as the node image sets it |

The pause image that holds every pod's sandbox is set in containerd's node configuration, not in any pod spec, so
no admission policy sees it: leave it on the provider's registry.

A copy in the cloud registry next to the cluster is the most robust: it shares the cluster's availability and needs no
credentials beyond the cluster's own identity.

- **AKS:** attach an Azure Container Registry once, which gives the kubelet identity pull rights, and import the
  images into it:

    ```sh
    az aks update --name "$CLUSTER" --resource-group "$RG" --attach-acr "$ACR"
    az acr import --name "$ACR" --source ghcr.io/infinitedepo/stashyard:2026.12.0 \
      --image infinitedepo/stashyard:2026.12.0
    ```

- **EKS:** copy the images into Amazon ECR, which nodes pull from with their node IAM role (for example with
  `crane copy`, `skopeo copy` or `oras cp`), or use an ECR pull-through cache rule for the upstream registry.

Then pin the digest in the chart's values, so a node pulls exactly the image you tested:

```yaml
image:
  repository: myregistry.azurecr.io/infinitedepo/stashyard
  tag: "2026.12.0@sha256:<digest>"   # the digest from `az acr repository show-manifests` or `crane digest`
```

Workloads that are not on that path (your applications, CI jobs, tools) are what Stashyard is for: they can pull
through it.

!!! tip "Mirror configuration that falls back"
    If nodes use Stashyard as a containerd mirror (`/etc/containerd/certs.d/<registry>/hosts.toml`) rather than
    image names under Stashyard's hostname, containerd tries the mirror first and then the upstream `server`, so an
    outage of Stashyard slows pulls instead of stopping them. Image names under Stashyard's own hostname have no such
    fallback. Managed node pools do not always let you change containerd's configuration; check your provider's
    support before relying on it.

### Enforce rule 1 with an admission policy

[`deploy/examples/no-self-pull-policy.yaml`](https://github.com/InfiniteDepo/stashyard/blob/main/deploy/examples/no-self-pull-policy.yaml)
is a `ValidatingAdmissionPolicy` (Kubernetes 1.30 or later) that refuses pods in the namespaces you list whose
containers, init containers or ephemeral containers use an image under Stashyard's hostname. It is evaluated by the
API server itself, so it does not depend on Stashyard or any webhook being up. Its parameters are a ConfigMap:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: stashyard-no-self-pull
  namespace: stashyard
data:
  registryHosts: "registry.example.org"                           # Stashyard's hostnames, comma-separated
  namespaces: "kube-system,stashyard,ingress-nginx,cert-manager"  # the bootstrap namespaces
```

Apply both, then check that a forbidden pod is refused without creating it:

```sh
kubectl apply -f deploy/examples/no-self-pull-policy.yaml
kubectl run probe -n kube-system --image registry.example.org/hub/busybox:1 --dry-run=server
# Error from server (Forbidden): ... must not pull through Stashyard ...
```

If the ConfigMap is missing, the policy allows everything rather than blocking those namespaces.

## Rule 2: never lose every replica at once

The chart's defaults already aim for this; keep them:

- `replicaCount: 2` or more (3 across three zones is better).
- `podDisruptionBudget.enabled: true` with `maxUnavailable: 1`, so a drain never evicts the last ready replica.
- The default scheduling rules: replicas prefer different nodes and spread across zones
  ([High availability](../ha.md)). On a cluster with zones, make the zone spread strict, so a zone outage leaves a
  replica elsewhere:

```yaml
replicaCount: 3
podDisruptionBudget:
  enabled: true
  maxUnavailable: 1
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: topology.kubernetes.io/zone
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        app.kubernetes.io/name: stashyard
        app.kubernetes.io/instance: stashyard   # the Helm release name
        app.kubernetes.io/component: server
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        app.kubernetes.io/name: stashyard
        app.kubernetes.io/instance: stashyard
        app.kubernetes.io/component: server
```

Setting `topologySpreadConstraints` replaces the chart's default spread, so list both constraints. The same applies
to what Stashyard depends on: run the ingress controller with two or more replicas and a PDB, and use a managed
PostgreSQL (Azure Database for PostgreSQL, Amazon RDS) or an in-cluster one with a standby
([Database failover](../ha.md#database-failover)).

## Rule 3: upgrade nodes by surge, never by emptying a pool

Node upgrades are when the loop bites. Upgrade so that new nodes join and serve before old ones go, one node at a
time, with PDBs respected.

### Before every node upgrade

- [ ] Every Stashyard replica is ready, and on at least two nodes (and zones):
      `kubectl get pods -n stashyard -l app.kubernetes.io/component=server -o wide`.
- [ ] The PDB allows one disruption: `kubectl get pdb -n stashyard` shows `ALLOWED DISRUPTIONS` of at least 1.
- [ ] The bootstrap images are external (rule 1): no image in the bootstrap namespaces starts with Stashyard's
      hostname, or the admission policy above is in place.
- [ ] A pull through Stashyard works from the cluster, for example
      `kubectl run pull-test --rm -it --restart=Never --image registry.example.org/hub/busybox:1 -- true`.
- [ ] A fresh database backup exists (the managed service's backup, or a `pg_dump`).

### AKS

Upgrade node pools with a surge of one node, so AKS adds a new node before it drains an old one, one node at a
time, honouring PDBs. A percentage surge (`--max-surge 33%`) adds and drains that share of the pool at once, three
nodes at a time in a nine-node pool; PDBs still hold, but several nodes go together.

```sh
# Upgrade the control plane only, then each node pool.
az aks upgrade --name "$CLUSTER" --resource-group "$RG" --kubernetes-version "$VERSION" --control-plane-only
az aks nodepool update --cluster-name "$CLUSTER" --resource-group "$RG" --name "$POOL" --max-surge 1
# With an Azure CLI that has --max-unavailable on node pools, also set it to 0, so no node goes before its surge one.
az aks nodepool upgrade --cluster-name "$CLUSTER" --resource-group "$RG" --name "$POOL" \
  --kubernetes-version "$VERSION"
# Node image updates (no Kubernetes version change) the same way:
az aks nodepool upgrade --cluster-name "$CLUSTER" --resource-group "$RG" --name "$POOL" --node-image-only
```

For a larger change, or to be able to go back, use a **blue/green** node pool:

1. Add the new pool next to the old one (`az aks nodepool add` with the new version or VM size) and wait until its
   nodes are `Ready`.
2. Cordon the old pool's nodes (`kubectl cordon -l agentpool=<old>`), then drain them one at a time
   (`kubectl drain <node> --ignore-daemonsets --delete-emptydir-data`), checking after each that Stashyard's replicas
   are ready on the new pool.
3. Delete the old pool (`az aks nodepool delete`) only after the new pool has served pulls for a while. Never delete
   the old pool first: its nodes are the only ones holding the images.

### EKS managed node groups

Managed node groups replace nodes with a rolling update that respects PDBs. With `maxUnavailable=1`, at most one
node is drained and replaced at a time (a larger value or a percentage drains several together). Set it, then
upgrade:

```sh
aws eks update-nodegroup-config --cluster-name "$CLUSTER" --nodegroup-name "$NODEGROUP" \
  --update-config maxUnavailable=1
aws eks update-nodegroup-version --cluster-name "$CLUSTER" --nodegroup-name "$NODEGROUP" \
  --kubernetes-version "$VERSION"
```

Do not pass `--force`: it replaces nodes even when a PDB would be violated. The blue/green approach works the same
way with a second node group: create it, drain the old one node by node, and delete it last.

## Optional: a system node pool

Keep Stashyard and what it depends on away from the churn of application workloads: run them on a small, dedicated
node pool (on AKS, a `System` mode pool, `az aks nodepool add --mode System`, with the `CriticalAddonsOnly=true:NoSchedule`
taint), with tolerations and a node selector in the chart's values, and upgrade that pool on its own, after the
others, with the checklist above. Application node upgrades then never move Stashyard at all.

```yaml
nodeSelector:
  kubernetes.azure.com/mode: system
tolerations:
  - key: CriticalAddonsOnly
    operator: Exists
    effect: NoSchedule
```

## Disaster recovery: a second site

For a cluster that must keep pulling when the whole Stashyard site is lost, run a second Stashyard site (in another
region or cluster) and put DNS failover in front of both:

- Replicate the local image repositories to the second site with [cross-site replication](../replication.md).
  Remote (cache) repositories need no replication: the second site keeps its own Docker Hub cache, which fills on
  first use.
- Give both sites the same hostname and a certificate for it, and fail the name over with a health-checked DNS or
  global load balancer: Azure Traffic Manager or Azure Front Door, or Amazon Route 53 failover records, probing
  `/readyz`.
- Credentials are per site ([what is not replicated](../replication.md#what-is-not-replicated)): an API key made at
  one site does not work at the other. Give the repositories nodes pull from `anonymousRead` (on a private network),
  or keep a pull secret that works at both sites, or failover will answer `401`.
- After a failover, promote the replicas that must take pushes, as in the
  [replication runbook](../replication-runbook.md#failover-after-a-home-site-is-lost).

## If the cluster is stuck anyway

Symptoms: Stashyard's pods are in `ImagePullBackOff` or `ErrImagePull` and nothing that pulls through it starts.

1. **Find out what cannot pull.** `kubectl get pods -A | grep -E 'ImagePull|ErrImage'` and
   `kubectl describe pod <pod>`: if Stashyard's own pods, or its database or ingress, pull through Stashyard, that is
   the loop.
2. **Point Stashyard at an external image.** Set the Deployment's image to the external registry directly, by
   digest, which needs nothing from the cluster:

    ```sh
    # <fullname> is the chart's full name: the release name, or <release>-stashyard (kubectl get deploy -n stashyard)
    kubectl -n stashyard set image deployment/<fullname> \
      stashyard=ghcr.io/infinitedepo/stashyard@sha256:<digest>
    kubectl -n stashyard rollout status deployment/<fullname>
    ```

    Do the same for its database, ingress controller or certificate manager if they are stuck too. If the nodes
    cannot reach the internet, import the image into the cluster's cloud registry first (`az acr import`, or a copy
    into ECR) and use that name.
3. **Check that pulls through Stashyard work again** (the pull test above), and let the other workloads recover
   (`kubectl rollout restart` the ones that gave up).
4. **Make the fix permanent.** `helm upgrade` with `image.repository` and the digest set as in rule 1, so the next
   `helm upgrade` does not put the old image name back, and apply the admission policy so it cannot happen again.
