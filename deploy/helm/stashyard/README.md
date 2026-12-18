# Stashyard Helm chart

Stashyard, a universal artifact repository: registries and caching proxies for many package formats. The chart
runs two or more stateless server pods in front of PostgreSQL and an object store (Azure Blob Storage, S3, or a
shared filesystem).

```sh
helm upgrade --install stashyard deploy/helm/stashyard -f my-values.yaml --wait
helm test stashyard
```

`values.yaml` documents every value. The installation guides cover the rest:

- [Install on Kubernetes (AKS)](https://github.com/infinitedepo/stashyard/blob/main/docs/install/kubernetes-aks.md):
  workload identity, PostgreSQL with Entra authentication, Blob Storage, Key Vault, and the most used values.
- [Configuration](https://github.com/infinitedepo/stashyard/blob/main/docs/configuration.md): every setting, which
  `env`, `extraEnv` and `envFrom` pass as `STASHYARD_*` variables.
- [High availability](https://github.com/infinitedepo/stashyard/blob/main/docs/ha.md): replicas, scheduling, rolling
  upgrades.

To try it on a laptop: `--set postgresql.enabled=true --set azurite.enabled=true` (or `minio.enabled=true` for S3),
then `kubectl port-forward svc/stashyard 8080:80`.

## Blob disk cache

Each pod can keep the blobs it serves most on a local disk, in front of the object store
([how the cache works](https://github.com/infinitedepo/stashyard/blob/main/docs/configuration.md#blob-disk-cache)).
It is off by default. `storage.cache.enabled`, `path` and `maxSize` set the cache; `storage.cache.volume` chooses
the volume mounted at `path`:

| `volume.type` | What it is | Kept across | Use it for |
| --- | --- | --- | --- |
| `emptyDir` (default) | A directory on the node's disk, or tmpfs with `emptyDir.medium: Memory` | container restarts | most clusters; fastest on nodes with local SSDs (on AKS, ephemeral OS disks) |
| `ephemeral` | A volume from `ephemeral.storageClassName`, created with the pod and deleted with it | container restarts | nodes whose own disks are small or slow |
| `hostPath` | A directory on the node, `hostPath.path` | pod replacements on the same node | keeping a large cache warm through upgrades, with the caveats below |

```yaml
storage:
  cache:
    enabled: true
    maxSize: 20GiB
    volume:
      type: emptyDir
      emptyDir:
        sizeLimit: 22Gi
```

```yaml
storage:
  cache:
    enabled: true
    maxSize: 115GiB
    volume:
      type: ephemeral
      ephemeral:
        storageClassName: managed-csi-premium   # AKS; gp3 on EKS, premium-rwo on GKE
        size: 128Gi
```

**Sizing.** `maxSize` is a cap Stashyard keeps to, evicting the least recently used blobs. Make the volume about a
tenth larger (`emptyDir.sizeLimit`, `ephemeral.size`): files being deleted, and blobs cached while the index is
rebuilt after a restart, can briefly use more. Each pod caches on its own, so the cluster uses `replicaCount` times
the volume. Choose `maxSize` from the working set of hot blobs, then adjust it by the hit rate
(`stashyard_blob_cache_requests_total` by `result`) and `stashyard_blob_cache_evictions_total`. With
`medium: Memory` the cache counts against the container's memory limit: raise `resources.limits.memory` by
`maxSize` and more.

**Restarts.** After a container restart the cache is still there: the pod serves at once, rebuilds the cache's
index in the background, and checks each kept file (its size and sha256) before serving it. A new pod (a rolling
upgrade, a rescheduled pod) gets a new `emptyDir` or ephemeral volume, so it starts with an empty cache and fills
it again from the object store.

**hostPath caveats.** A `hostPath` cache outlives the pod, which is what it is for, but:

- The directory must be writable by the pod's user (`podSecurityContext.runAsUser`, 65532): the chart's pod runs
  without root and Kubernetes does not apply `fsGroup` to `hostPath` volumes. With `type: DirectoryOrCreate` the
  kubelet creates a missing directory owned by root, which the pod cannot write, so create it beforehand (in the
  node image, or with a DaemonSet you run) and give it to 65532.
- Run at most one Stashyard pod per node. Two pods on one node would share the directory: the second one finds the
  cache's lock file held, logs a warning and serves without a cache. Use a required pod anti-affinity in
  `affinity` (the chart's default is only preferred), and note that during a rolling upgrade a new pod can land on
  a node whose old pod still runs: it serves without the cache until it next restarts.
- Whoever can write the node's directory decides what the pod reads from it. Stashyard checks every file it finds
  before serving it and never follows symbolic links inside its cache directories, but give the directory to the
  pod's user only, not to other workloads.
- The data stays on the node after the release is uninstalled; delete the directory yourself.
- Many clusters restrict `hostPath` (Pod Security Standards `baseline` and `restricted` refuse it).

The cache never affects availability: a pod whose cache directory is unusable logs a warning and serves from the
object store.
