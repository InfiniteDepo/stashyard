# Install on Kubernetes (AKS)

The Helm chart in `deploy/helm/stashyard` runs Stashyard on any Kubernetes cluster. This guide runs it on Azure
Kubernetes Service (AKS) with Azure Database for PostgreSQL and Azure Blob Storage. Stashyard reaches Blob Storage
through workload identity, so no storage keys are stored anywhere.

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
ID=stashyard-identity           # user-assigned managed identity
NS=stashyard                    # Kubernetes namespace
HOST=registry.example.org
```

The chart's default image is `ghcr.io/infinitedepo/stashyard` at the chart's version. Until a release is
published there, build the image (`docker build -t <your registry>/stashyard:dev .`), push it to a registry the
cluster can pull from, and set `image.repository` and `image.tag`.

## 1. PostgreSQL

```sh
az postgres flexible-server create -g $RG -n $PG -l $LOCATION --version 16 \
  --tier GeneralPurpose --sku-name Standard_D2ds_v5 --storage-size 128 \
  --admin-user stashyard --admin-password '<a strong password>' --public-access None
az postgres flexible-server db create -g $RG -s $PG -d stashyard
```

Give the server private access to the cluster's virtual network (or a private endpoint). The database URL is then
`postgres://stashyard:<password>@$PG.postgres.database.azure.com:5432/stashyard?sslmode=require`.

## 2. Blob Storage and workload identity

```sh
az storage account create -g $RG -n $SA -l $LOCATION --sku Standard_ZRS --kind StorageV2 \
  --allow-blob-public-access false --min-tls-version TLS1_2
az storage container create --account-name $SA -n stashyard --auth-mode login

az identity create -g $RG -n $ID
CLIENT_ID=$(az identity show -g $RG -n $ID --query clientId -o tsv)
PRINCIPAL_ID=$(az identity show -g $RG -n $ID --query principalId -o tsv)
az role assignment create --assignee-object-id $PRINCIPAL_ID --assignee-principal-type ServicePrincipal \
  --role "Storage Blob Data Contributor" \
  --scope $(az storage account show -g $RG -n $SA --query id -o tsv)

# Trust the cluster's service account "stashyard" in namespace $NS.
ISSUER=$(az aks show -g $RG -n $AKS --query oidcIssuerProfile.issuerUrl -o tsv)
az identity federated-credential create -g $RG --identity-name $ID -n stashyard-aks \
  --issuer $ISSUER --subject system:serviceaccount:$NS:stashyard --audience api://AzureADTokenExchange
```

## 3. Secrets

Keep the secrets in a Kubernetes Secret you create yourself (or sync from Key Vault with the Secrets Store CSI
driver), so they are not in Helm values:

```sh
kubectl create namespace $NS
kubectl -n $NS create secret generic stashyard-secrets \
  --from-literal=secrets-key="$(openssl rand -base64 32)" \
  --from-literal=admin-password='<the initial admin password>' \
  --from-literal=database-url='postgres://stashyard:<password>@'$PG'.postgres.database.azure.com:5432/stashyard?sslmode=require'
```

Back up `secrets-key`: stored upstream credentials (remote repository passwords and tokens) cannot be read without
it.

## 4. Install

```yaml
# values-aks.yaml
replicaCount: 3
publicURL: https://registry.example.org
secrets:
  existingSecret: stashyard-secrets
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
curl https://$HOST/readyz
```

Log in to the portal at `https://registry.example.org` as `admin` with the password from the secret, then create
repositories (docs/formats/) and API keys.

The ingress must stream bodies rather than buffer them: container layers and model files can be many gigabytes.
The annotations above do that for ingress-nginx; for Application Gateway for Containers or another controller, set
its equivalents (no request size limit, no buffering, long timeouts).

Pods wait 10 seconds in a `preStop` sleep before they are signalled, so the Service and ingress stop routing to them
first; the native sleep action needs Kubernetes 1.30 or newer (every supported AKS version has it). They then drain
in-flight requests for `shutdownTimeoutSeconds` (30 by default).

## Upgrades

`helm upgrade` replaces one pod at a time and never takes a ready replica away first (`maxUnavailable: 0`). Database
migrations run on startup. Set `image.tag` to pin a version.

## Chart values

`deploy/helm/stashyard/values.yaml` documents every value. The most used:

| Value | Purpose |
| --- | --- |
| `publicURL` | The URL clients reach Stashyard at (needed for single sign-on and the registry token service). |
| `secrets.existingSecret` | A Secret holding every secret: `secrets-key` and `database-url`, and optionally `admin-password`, `bootstrap-token`, `azure-connection-string`, `s3-access-key-id`, `s3-secret-access-key` (and `postgres-password` with the bundled PostgreSQL). With it, secrets in values (`database.url`, storage credentials, `postgresql.password`, `secrets.*`) are refused. Without it, the chart creates a Secret from those values, generating the secrets key and admin password on first install and keeping them on upgrades and uninstall. |
| `database.url` | An external PostgreSQL, without `secrets.existingSecret`. |
| `storage.type` | `azure`, `s3` or `filesystem` (a ReadWriteMany volume, or a single replica). |
| `workloadIdentity.azure`, `.aws.roleARN`, `.gcp.serviceAccount` | Service account annotations (and the pod label for Azure) for keyless cloud access. |
| `env`, `extraEnv`, `envFrom` | Any other setting from docs/configuration.md, as `STASHYARD_*` environment variables. |
| `metrics.enabled`, `metrics.port`, `metrics.podAnnotations`, `metrics.serviceMonitor` | Prometheus metrics at `/metrics` on a separate `metrics` port (9090, not routed by the Ingress), `prometheus.io/*` pod annotations, and a prometheus-operator ServiceMonitor ([observability](../observability.md)). OpenTelemetry tracing is set with `OTEL_*` variables in `env`. |
| `postgresql.enabled`, `azurite.enabled` | A bundled PostgreSQL and Azurite, for evaluation only. |

To try the chart on a laptop with the bundled PostgreSQL and Azurite:

```sh
helm install stashyard deploy/helm/stashyard --set postgresql.enabled=true --set azurite.enabled=true
kubectl port-forward svc/stashyard 8080:80
```

`make test-k8s` does the same on a kind cluster with a locally built image and smoke-tests it.
