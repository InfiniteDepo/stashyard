# Configuration

A node reads defaults, then an optional YAML file (`stashyard serve -config stashyard.yaml` or
`STASHYARD_CONFIG`), then environment variables, which win. Every string setting below also accepts
`<VARIABLE>_FILE` naming a file that holds the value, for Kubernetes secrets and similar
(for example `STASHYARD_BOOTSTRAP_TOKEN_FILE=/run/secrets/token`).

Unknown YAML keys are rejected, and all invalid settings are reported at once.

```yaml
node:
  id: node-1                      # STASHYARD_NODE_ID (default: hostname-pid)
server:
  listen: ":8080"                 # STASHYARD_LISTEN
  shutdownTimeout: 30s            # STASHYARD_SHUTDOWN_TIMEOUT: time to drain requests on shutdown
  readHeaderTimeout: 10s          # STASHYARD_READ_HEADER_TIMEOUT
log:
  level: info                     # STASHYARD_LOG_LEVEL: debug, info, warn, error
  format: json                    # STASHYARD_LOG_FORMAT: json, text
database:
  url: postgres://stashyard:secret@db.example.org:5432/stashyard   # STASHYARD_DATABASE_URL (required)
  maxConns: 32                    # STASHYARD_DATABASE_MAX_CONNS
  autoMigrate: true               # STASHYARD_DATABASE_AUTO_MIGRATE
storage:
  type: filesystem                # STASHYARD_STORAGE_TYPE: filesystem, s3, azure
  filesystem:
    path: ./data                  # STASHYARD_STORAGE_PATH
  s3:
    bucket: artifacts             # STASHYARD_S3_BUCKET
    prefix: stashyard/            # STASHYARD_S3_PREFIX
    region: eu-west-1             # STASHYARD_S3_REGION
    endpoint: https://s3.example.org   # STASHYARD_S3_ENDPOINT (S3-compatible stores; empty for AWS)
    usePathStyle: true            # STASHYARD_S3_USE_PATH_STYLE
    accessKeyID: ""               # STASHYARD_S3_ACCESS_KEY_ID (empty: AWS default chain, IAM role, IRSA)
    secretAccessKey: ""           # STASHYARD_S3_SECRET_ACCESS_KEY
  azure:
    container: artifacts          # STASHYARD_AZURE_CONTAINER
    prefix: stashyard/            # STASHYARD_AZURE_PREFIX
    accountURL: https://account.blob.core.windows.net   # STASHYARD_AZURE_ACCOUNT_URL (Entra ID / workload identity)
    connectionString: ""          # STASHYARD_AZURE_CONNECTION_STRING (alternative to accountURL)
    createContainer: false        # STASHYARD_AZURE_CREATE_CONTAINER
auth:
  bootstrapToken: ""              # STASHYARD_BOOTSTRAP_TOKEN: admin token; without it the node is read-only
secrets:
  key: ""                         # STASHYARD_SECRETS_KEY: base64 32-byte key for stored upstream credentials
gc:
  interval: 1h                    # STASHYARD_GC_INTERVAL
  grace: 24h                      # STASHYARD_GC_GRACE: minimum age of an unreferenced blob before deletion
  uploadGrace: 24h                # STASHYARD_GC_UPLOAD_GRACE: age at which an unfinished upload is abandoned
jobs:
  workers: 4                      # STASHYARD_JOBS_WORKERS
remote:
  timeout: 30s                    # STASHYARD_REMOTE_TIMEOUT: connect + response headers
  stallTimeout: 30s               # STASHYARD_REMOTE_STALL_TIMEOUT: resume a body that stops flowing
  attempts: 4                     # STASHYARD_REMOTE_ATTEMPTS
```

With S3, add a lifecycle rule to the bucket that aborts incomplete multipart uploads after a day
(`AbortIncompleteMultipartUpload`): parts of an upload interrupted by a node crash are not cleaned up otherwise.

Generate a secrets key with `openssl rand -base64 32`. Keep it safe: stored upstream credentials cannot be decrypted
without it.

## High availability

Run any number of nodes with the same `database` and `storage` settings (S3 or Azure Blob, or a filesystem shared
by every node) behind any HTTP load balancer, without sticky sessions. Give each node a distinct `node.id`. The
load balancer should stream request and response bodies (no buffering) and fail over quickly to healthy nodes;
`deploy/compose/nginx.conf` is a working example. Use `/healthz` for liveness and `/readyz` for readiness: readiness
turns false while a node drains during shutdown.
