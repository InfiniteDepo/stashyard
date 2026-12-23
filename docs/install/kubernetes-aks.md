---
title: "Install on Kubernetes (AKS) with the Helm chart"
description: "Install Stashyard on Kubernetes with its Helm chart, shown on AKS with Azure Database for PostgreSQL, Blob Storage, Key Vault and workload identity set up."
---
# Install on Kubernetes (AKS)

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository with an official Helm chart. This guide
installs it on Azure Kubernetes Service with managed PostgreSQL, Blob Storage and Key Vault, and the chart runs on
any other Kubernetes cluster as well.

The Helm chart in `deploy/helm/stashyard` runs Stashyard on any Kubernetes cluster. This guide runs it on Azure
Kubernetes Service (AKS) with Azure Database for PostgreSQL, Azure Blob Storage and Azure Key Vault. Stashyard
signs in to all three with one managed identity through workload identity: no database password or storage key
exists, and its own secrets stay in Key Vault, so the cluster holds only references to them.

Each Stashyard node is stateless: the chart runs two or more replicas behind one Service, with a
PodDisruptionBudget, rolling updates that keep every replica serving, and startup, liveness (`/healthz`) and
readiness (`/readyz`) probes.

## What you need

- An AKS cluster with the OIDC issuer and workload identity enabled
  (`az aks update --enable-oidc-issuer --enable-workload-identity`)
- An ingress controller (this guide uses ingress-nginx) and a TLS certificate for your host name
- `az`, `kubectl` and `helm` (3.12 or newer)

The commands below use these placeholders; replace them with your own:

```sh
RG=stashyard-rg
LOCATION=westeurope
AKS=stashyard-aks
PG=stashyard-pg                 # PostgreSQL flexible server name (globally unique)
SA=stashyardblobs               # storage account name (globally unique)
ID=stashyard-identity           # user-assigned managed identity (also its PostgreSQL role name)
KV=stashyard-kv                 # Key Vault name (globally unique)
NS=stashyard                    # Kubernetes namespace
HOST=registry.example.org
```

Each release attaches the chart, `stashyard-YYYY.M.N.tgz`, with its `version` and `appVersion` set to the release
([versions and release assets](../releasing.md)); its default image is `ghcr.io/infinitedepo/stashyard` at that
version, such as `2026.12.0`. Install it by its URL in place of `deploy/helm/stashyard` below. The chart in a checkout
(`deploy/helm/stashyard`) is versioned `0.1.0`, an image tag no release has: with it, build the image
(`docker build -t <your registry>/stashyard:dev .`), push it to a registry the cluster can pull from, and set
`image.repository` and `image.tag`.

## 1. Managed identity

```sh
az identity create -g $RG -n $ID
CLIENT_ID=$(az identity show -g $RG -n $ID --query clientId -o tsv)
PRINCIPAL_ID=$(az identity show -g $RG -n $ID --query principalId -o tsv)

# Trust the cluster's service account "stashyard" in namespace $NS.
ISSUER=$(az aks show -g $RG -n $AKS --query oidcIssuerProfile.issuerUrl -o tsv)
az identity federated-credential create -g $RG --identity-name $ID -n stashyard-aks \
  --issuer $ISSUER --subject system:serviceaccount:$NS:stashyard --audience api://AzureADTokenExchange
```

## 2. PostgreSQL with Microsoft Entra authentication

Create the server with Entra authentication only, and make yourself its Entra admin:

```sh
az postgres flexible-server create -g $RG -n $PG -l $LOCATION --version 16 \
  --tier GeneralPurpose --sku-name Standard_D2ds_v5 --storage-size 128 \
  --microsoft-entra-auth Enabled --password-auth Disabled --public-access None
az postgres flexible-server db create -g $RG -s $PG -d stashyard
ME=$(az ad signed-in-user show --query userPrincipalName -o tsv)
az postgres flexible-server microsoft-entra-admin create -g $RG -s $PG \
  --display-name "$ME" --object-id $(az ad signed-in-user show --query id -o tsv) --type User
```

Give the server private access to the cluster's virtual network (or a private endpoint). Then, from a machine that
can reach it, sign in with your own Entra token and create a role for the managed identity:

```sh
export PGPASSWORD=$(az account get-access-token --resource-type oss-rdbms --query accessToken -o tsv)
psql "host=$PG.postgres.database.azure.com user=$ME dbname=postgres sslmode=verify-full sslrootcert=system" \
  -c "SELECT * FROM pgaadauth_create_principal('$ID', false, false);"
psql "host=$PG.postgres.database.azure.com user=$ME dbname=stashyard sslmode=verify-full sslrootcert=system" \
  -c "GRANT CONNECT, CREATE, TEMPORARY ON DATABASE stashyard TO \"$ID\"; GRANT ALL ON SCHEMA public TO \"$ID\";"
```

Stashyard connects as that role with a token instead of a password (`database.entraAuth`), so the database URL holds
no secret: `postgres://$ID@$PG.postgres.database.azure.com:5432/stashyard?sslmode=verify-full`. The token is sent as
the password, so Stashyard requires `sslmode=verify-full` with `entraAuth` (it checks the server's certificate and
name, and never falls back to plain text) and refuses to start with any other mode. (`sslrootcert=system` above
needs psql 16 or newer; Stashyard uses the system's CAs by default.) Artifact search uses the
`pg_trgm` extension when it is available: allow-list it in the server parameter `azure.extensions` before the first
start (search still works without it, by scanning).

## 3. Blob Storage

```sh
az storage account create -g $RG -n $SA -l $LOCATION --sku Standard_ZRS --kind StorageV2 \
  --allow-blob-public-access false --min-tls-version TLS1_2
az storage container create --account-name $SA -n stashyard --auth-mode login
az role assignment create --assignee-object-id $PRINCIPAL_ID --assignee-principal-type ServicePrincipal \
  --role "Storage Blob Data Contributor" \
  --scope $(az storage account show -g $RG -n $SA --query id -o tsv)
```

## 4. Secrets in Key Vault

Keep the secrets key and the initial admin password in Key Vault, readable by the managed identity. (Setting them
needs the "Key Vault Secrets Officer" role on the vault for your own account.)

```sh
az keyvault create -g $RG -n $KV -l $LOCATION --enable-rbac-authorization true
az role assignment create --assignee-object-id $PRINCIPAL_ID --assignee-principal-type ServicePrincipal \
  --role "Key Vault Secrets User" --scope $(az keyvault show -g $RG -n $KV --query id -o tsv)
az keyvault secret set --vault-name $KV -n stashyard-secrets-key --value "$(openssl rand -base64 32)"
az keyvault secret set --vault-name $KV -n stashyard-admin-password --value '<the initial admin password>'
```

The chart reads its secrets from a Kubernetes Secret. Put [Key Vault references](../configuration.md#secrets-in-azure-key-vault)
in it instead of the values: each node reads the secrets from Key Vault at startup with its workload identity. The
database URL needs no secret at all.

```sh
kubectl create namespace $NS
kubectl -n $NS create secret generic stashyard-secrets \
  --from-literal=secrets-key="keyvault:https://$KV.vault.azure.net/secrets/stashyard-secrets-key" \
  --from-literal=admin-password="keyvault:https://$KV.vault.azure.net/secrets/stashyard-admin-password" \
  --from-literal=database-url="postgres://$ID@$PG.postgres.database.azure.com:5432/stashyard?sslmode=verify-full"
```

Back up the `stashyard-secrets-key` secret (Key Vault's soft delete and purge protection help): stored upstream
credentials (remote repository passwords and tokens) cannot be read without it. Other secrets, such as an LDAP bind
password or an SMTP password for [API key expiry reminders](../configuration.md#users-api-keys-and-permissions),
work the same way: store them in Key Vault and pass references with `env`.

## 5. Install

```yaml
# values-aks.yaml
replicaCount: 3
publicURL: https://registry.example.org
secrets:
  existingSecret: stashyard-secrets
env:
  STASHYARD_DATABASE_ENTRA_AUTH: "true"     # sign in to PostgreSQL with the workload identity's token
storage:
  type: azure
  azure:
    accountURL: https://stashyardblobs.blob.core.windows.net
    container: stashyard
serviceAccount:
  name: stashyard
workloadIdentity:
  azure:
    enabled: true
    clientID: <CLIENT_ID>
ingress:
  enabled: true
  className: nginx
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: "0"
    nginx.ingress.kubernetes.io/proxy-request-buffering: "off"
    nginx.ingress.kubernetes.io/proxy-buffering: "off"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "3600"
  hosts:
    - host: registry.example.org
      paths: [/]
  tls:
    - secretName: registry-tls
      hosts: [registry.example.org]
autoscaling:
  enabled: true
  minReplicas: 3
  maxReplicas: 10
```

```sh
helm upgrade --install stashyard deploy/helm/stashyard -n $NS -f values-aks.yaml --wait
helm test stashyard -n $NS   # a pod that checks the Service's /readyz, with the server image
curl https://$HOST/readyz
```

Log in to the portal at `https://registry.example.org` as `admin` with the password you stored in Key Vault, then
create repositories (docs/formats/) and API keys. A node that cannot read a referenced secret, or sign in to the
database, does not start: `kubectl -n $NS logs` names the setting and the error (often a missing role assignment,
which can take a few minutes to apply).

The ingress must stream bodies rather than buffer them: container layers and model files can be many gigabytes.
The annotations above do that for ingress-nginx; for Application Gateway for Containers or another controller, set
its equivalents (no request size limit, no buffering, long timeouts).

Pods wait 10 seconds in a `preStop` sleep before they are signalled, so the Service and ingress stop routing to them
first; the native sleep action needs Kubernetes 1.30 or newer (every supported AKS version has it). They then drain
in-flight requests for `shutdownTimeoutSeconds` (30 by default).

## Blob disk cache

Each pod can keep the blobs it serves most on a local disk, so hot downloads (base images, popular packages) do
not read Blob Storage every time ([Configuration](../configuration.md#blob-disk-cache)). It is off by default.
Turn it on in `values-aks.yaml` with one of these volumes:

```yaml
# On the node's disk. Fastest and free on a node pool with ephemeral OS disks (--node-osdisk-type Ephemeral),
# where it is the VM's local SSD; kept across container restarts, emptied when the pod is replaced.
storage:
  cache:
    enabled: true
    maxSize: 50GiB
    volume:
      type: emptyDir
      emptyDir:
        sizeLimit: 55Gi        # the pod is evicted past this; keep it about a tenth over maxSize
```

```yaml
# A Premium SSD per pod, created with it and deleted with it: when the nodes' disks are small or slow.
storage:
  cache:
    enabled: true
    maxSize: 230GiB
    volume:
      type: ephemeral
      ephemeral:
        storageClassName: managed-csi-premium
        size: 256Gi
```

A Premium SSD's throughput and IOPS grow with its size tier (a 256 GiB disk is a P15), so size it for both the
working set and the read rate; attaching it adds some seconds to each pod's start, and counts against the VM
size's data disk limit. Each pod caches on its own, so the disk used is `replicaCount` times the size. A pod in the
middle of a rolling upgrade starts with an empty cache; a `hostPath` volume keeps the cache for the next pod on the
same node, with the caveats in the
[chart README](https://github.com/infinitedepo/stashyard/blob/main/deploy/helm/stashyard/README.md#blob-disk-cache).

To size `maxSize`, watch the hit rate,
`sum(rate(stashyard_blob_cache_requests_total{result="hit"}[1h])) / sum(rate(stashyard_blob_cache_requests_total[1h]))`,
and `rate(stashyard_blob_cache_evictions_total[1h])`: many evictions with a low hit rate mean the working set does
not fit, and a hit rate that no longer rises with a larger cache means it does.

## Upgrades

`helm upgrade` replaces one pod at a time and never takes a ready replica away first (`maxUnavailable: 0`). Database
migrations run on startup. Upgrade to a release with its chart; `image.tag` overrides the chart's image tag
(`2026.12.0` or `v2026.12.0`; `2026.12` follows that month's patch releases).

## Chart values

`deploy/helm/stashyard/values.yaml` documents every value. The most used:

| Value | Purpose |
| --- | --- |
| `publicURL` | The URL clients reach Stashyard at (needed for single sign-on and the registry token service). |
| `secrets.existingSecret` | A Secret holding every secret: `secrets-key` and `database-url`, and optionally `admin-password`, `bootstrap-token`, `azure-connection-string`, `s3-access-key-id`, `s3-secret-access-key` (`postgres-password` is required with the bundled PostgreSQL, and both `s3-*` keys with the bundled MinIO). With it, secrets in values (`database.url`, storage credentials, `postgresql.password`, `secrets.*`) are refused. Without it, the chart creates a Secret from those values, generating the secrets key and admin password on first install and keeping them on upgrades and uninstall. |
| `database.url` | An external PostgreSQL, without `secrets.existingSecret`. |
| `storage.type` | `azure`, `s3` or `filesystem` (a ReadWriteMany volume, or a single replica). |
| `workloadIdentity.azure`, `.aws.roleARN`, `.gcp.serviceAccount` | Service account annotations (and the pod label for Azure) for keyless cloud access. |
| `env`, `extraEnv`, `envFrom` | Any other setting from docs/configuration.md, as `STASHYARD_*` environment variables. |
| `metrics.enabled`, `metrics.port`, `metrics.podAnnotations`, `metrics.serviceMonitor` | Prometheus metrics at `/metrics` on a separate `metrics` port (9090, not routed by the Ingress), `prometheus.io/*` pod annotations, and a prometheus-operator ServiceMonitor ([observability](../observability.md)). OpenTelemetry tracing is set with `OTEL_*` variables in `env`. |
| `networkPolicy.enabled`, `networkPolicy.metricsFrom` | NetworkPolicies, off by default (needs a CNI that enforces them): the http port open to all, the `metrics` port only from the `metricsFrom` peers (such as your Prometheus; none when empty), and the bundled PostgreSQL, Azurite and MinIO only from the Stashyard pods. Egress is not restricted. |
| `postgresql.enabled`, `azurite.enabled`, `minio.enabled` | A bundled PostgreSQL, and a bundled Azurite (Azure Blob) or MinIO (S3) object store, for evaluation only. Enable at most one of Azurite and MinIO: either replaces `storage`. |
| `storage.cache` | A disk cache of hot blobs in each pod, in an `emptyDir`, a generic ephemeral volume from a StorageClass, or a `hostPath` ([above](#blob-disk-cache)). Off by default. |
| `tests.uploadDownload.enabled` | Make `helm test` also upload a file and download it again (see below). Off by default. |

To try the chart on a laptop with the bundled PostgreSQL and Azurite:

```sh
helm install stashyard deploy/helm/stashyard --set postgresql.enabled=true --set azurite.enabled=true
kubectl port-forward svc/stashyard 8080:80
```

For S3 storage instead, use `--set minio.enabled=true` in place of `azurite.enabled`. Stashyard then uses the bucket
`minio.bucket` (`stashyard`) with path-style addressing, and the bundled MinIO's root user and password are the
Secret's `s3-access-key-id` and `s3-secret-access-key`. The chart generates them on first install (or takes
`storage.s3.accessKeyID` and `secretAccessKey`) and keeps them on upgrades. With `secrets.existingSecret`, put both
keys in that Secret. MinIO no longer publishes community images
([ADR 0009](../adr/0009-s3-tests-against-garage.md)), so `minio.image` defaults to Chainguard's public build, pinned
by digest.

`helm test` always checks that the Service answers `/readyz`. With `tests.uploadDownload.enabled=true`, it also
creates a generic repository with a unique name, uploads 1 MiB to it, downloads the file, compares the bytes, and
deletes the repository, which proves that the database and the object store work end to end. It signs in with the
Secret's `bootstrap-token`, or else as `admin` with its `admin-password`, so one of them must hold the actual value:
a Key Vault reference, as in the AKS setup above, or an initial admin password that has since been changed does not
work.

`make test-k8s` installs the chart on a kind cluster with a locally built image and the bundled PostgreSQL and
Azurite, and smoke-tests it. In CI, chart-testing (`ct install`) also installs it with each
`deploy/helm/stashyard/ci/*-values.yaml` (Azurite, and MinIO for S3) and runs `helm test` with the upload test on.
