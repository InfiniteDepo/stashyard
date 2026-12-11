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
  publicURL: https://registry.example.org   # STASHYARD_PUBLIC_URL: external base URL; needed for single sign-on
  trustProxyHeaders: false        # STASHYARD_TRUST_PROXY_HEADERS: client IP = last X-Forwarded-For entry (set by the LB)
log:
  level: info                     # STASHYARD_LOG_LEVEL: debug, info, warn, error
  format: json                    # STASHYARD_LOG_FORMAT: json, text
metrics:                          # Prometheus metrics (docs/observability.md)
  enabled: true                   # STASHYARD_METRICS_ENABLED: serve /metrics
  listen: ""                      # STASHYARD_METRICS_ADDR: serve /metrics on its own address (e.g. ":9090"), not the main port
  public: false                   # STASHYARD_METRICS_PUBLIC: on the main port, let anyone scrape (default: token or admin)
  token: ""                       # STASHYARD_METRICS_TOKEN: bearer token for scrapes (required on the metrics port if set)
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
  initialAdmin:                   # created at startup when no enabled admin exists
    username: admin               # STASHYARD_ADMIN_USERNAME
    password: ""                  # STASHYARD_ADMIN_PASSWORD (12+ characters; use STASHYARD_ADMIN_PASSWORD_FILE)
  bootstrapToken: ""              # STASHYARD_BOOTSTRAP_TOKEN: break-glass admin credential; leave empty normally
  sessionTTL: 12h                 # STASHYARD_SESSION_TTL: portal session lifetime
  tokens:                         # API key policy (groups can raise maxLifetime with tokenMaxLifetime)
    maxLifetime: 365d             # STASHYARD_TOKEN_MAX_LIFETIME
    defaultLifetime: 365d         # STASHYARD_TOKEN_DEFAULT_LIFETIME
    allowNonExpiring: false       # STASHYARD_TOKEN_ALLOW_NON_EXPIRING
  oidc: []                        # OpenID Connect providers, see "Single sign-on" below
  saml: []                        # SAML 2.0 providers
apply:
  file: ""                        # STASHYARD_APPLY_FILE: config-as-code file applied at startup (docs/config-as-code.md)
secrets:
  key: ""                         # STASHYARD_SECRETS_KEY: base64 32-byte key for stored upstream credentials and registry tokens
gc:
  interval: 1h                    # STASHYARD_GC_INTERVAL
  grace: 24h                      # STASHYARD_GC_GRACE: minimum age of an unreferenced blob before deletion
  uploadGrace: 24h                # STASHYARD_GC_UPLOAD_GRACE: age at which an unfinished upload is abandoned
cleanup:
  enabled: true                   # STASHYARD_CLEANUP_ENABLED: false pauses scheduled cleanup runs (docs/cleanup.md)
jobs:
  workers: 4                      # STASHYARD_JOBS_WORKERS
remote:
  timeout: 30s                    # STASHYARD_REMOTE_TIMEOUT: connect + response headers
  stallTimeout: 30s               # STASHYARD_REMOTE_STALL_TIMEOUT: resume a body that stops flowing
  attempts: 4                     # STASHYARD_REMOTE_ATTEMPTS
vulnerabilities:                  # the vulnerability gate (docs/vulnerabilities.md)
  policy:                         # global policy; repositories override parts of it
    mode: block                   # STASHYARD_VULN_MODE: block, report-only, off
    severities: [critical, high]  # STASHYARD_VULN_SEVERITIES (comma-separated)
    fixedOnly: null               # null: true for remote repositories, false otherwise
    licenses: {allow: [], deny: []}
    minAge: null                  # e.g. 72h
  exceptionMaxLifetime: 365d      # STASHYARD_VULN_EXCEPTION_MAX_LIFETIME
  osv:
    url: https://osv-vulnerabilities.storage.googleapis.com   # STASHYARD_OSV_URL: OSV export base, a mirror,
                                  # file:///dir for air-gapped installs, or empty to only import through the API
    feeds: [npm, PyPI, Maven, ...] # STASHYARD_OSV_FEEDS (comma-separated OSV ecosystems; default: all supported)
    refreshInterval: 1h           # STASHYARD_OSV_REFRESH_INTERVAL (at least 5m)
  trivy:                          # container image scans (docs/vulnerabilities.md#container-images)
    path: ""                      # STASHYARD_TRIVY_PATH: the trivy executable; empty turns image scans off
                                  # (the container image sets /usr/local/bin/trivy)
    server: ""                    # STASHYARD_TRIVY_SERVER: a Trivy server URL holding the database
    cacheDir: ""                  # STASHYARD_TRIVY_CACHE_DIR: database and cache without a server
    offline: false                # STASHYARD_TRIVY_OFFLINE: never download the database (air-gapped)
    timeout: 10m                  # STASHYARD_TRIVY_TIMEOUT: one scan
    rescanAfter: 24h              # STASHYARD_TRIVY_RESCAN_AFTER: a pull after this rescans in the background
```

With S3, add a lifecycle rule to the bucket that aborts incomplete multipart uploads after a day
(`AbortIncompleteMultipartUpload`): parts of an upload interrupted by a node crash are not cleaned up otherwise.

Generate a secrets key with `openssl rand -base64 32`. Keep it safe: stored upstream credentials cannot be decrypted
without it. Single sign-on also needs it (login state is signed with a key derived from it), as do anonymous Docker
pulls (registry tokens are sealed with it), and every node must use the same key.

Remote repositories follow an upstream's redirects, but never from https to plain http, never with the upstream's
credentials to another host, and never to another host that is not a public address (loopback, private,
link-local, shared `100.64.0.0/10`, `0.0.0.0/8` or NAT64 `64:ff9b::/96`): an upstream must not point the server
at its own network. A redirect to an internal address is still followed when it goes to the upstream's own host
(any port), to a host in the remote's `remote.fileHosts`, or when the upstream itself is on an internal address:
an internal Nexus, Harbor or Artifactory may redirect downloads to internal object storage (MinIO, an S3 VPC
endpoint). For a public upstream that redirects to an internal host, list that host in `remote.fileHosts`.

Durations use Go syntax (`90m`, `12h`); API key lifetimes also accept days (`30d`, `365d`).

OpenTelemetry tracing is configured with the standard `OTEL_*` environment variables, not in this file: it is on
when `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) is set. See
[observability](observability.md).

## Users, API keys and permissions

On first start, set `STASHYARD_ADMIN_PASSWORD` to create the `admin` user. If every admin is later disabled or
deleted, the next start re-creates or re-enables it with that password. To recover without it, run
`stashyard admin reset-password <user>` on a machine with the node configuration; it works directly against the
database.

Credentials, in every API and package client:

- API keys (`sy_...`) as a bearer token, or as the password of HTTP basic auth with any username. Users create
  their own with `POST /api/v1/tokens` or `stashyard login`; keys never exceed their owner's permissions and can be
  narrowed to repositories and to read-only.
- Local username and password over HTTP basic auth. Ten failed attempts lock the account for 15 minutes.
- Portal sessions (`POST /api/v1/auth/login` or single sign-on). Requests that change state with a session cookie
  must send the `X-Stashyard-Request: 1` header.

Wrong or expired credentials get `401`; they are never treated as anonymous. Anonymous read is off unless a
repository sets `anonymousRead: true`. Grant access with permission targets (`/api/v1/permissions`,
`stashyard admin permissions put`, or [config as code](config-as-code.md)). Actions are `read`, `annotate`,
`deploy`, `delete`, `manage` (implies all) and `scan-exception`; every action implies `read`.

## Single sign-on

Set `server.publicURL` and `secrets.key`, then add providers. Users are created at their first sign-in; their SSO
groups map to Stashyard groups whose `externalNames` contain the group name or id, re-synced at every sign-in.

```yaml
auth:
  oidc:
    - name: corp                          # URL-safe; callback is <publicURL>/api/v1/auth/oidc/corp/callback
      displayName: Corporate login
      issuer: https://login.example.org/tenant-id/v2.0
      clientID: 00000000-0000-0000-0000-000000000000
      clientSecretFile: /run/secrets/oidc-client-secret   # or clientSecret
      scopes: [openid, profile, email]    # default; add what your provider needs for group claims
      usernameClaim: preferred_username   # default; falls back to email
      groupsClaim: groups                 # default
  saml:
    - name: adfs                          # SP metadata: <publicURL>/api/v1/auth/saml/adfs/metadata
      displayName: ADFS
      idpMetadataURL: https://idp.example.org/FederationMetadata/2007-06/FederationMetadata.xml  # or idpMetadataFile
      certificateFile: /run/secrets/saml.crt   # service provider signing certificate and key
      keyFile: /run/secrets/saml.key
      usernameAttribute: ""               # default: the NameID
      emailAttribute: email
      nameAttribute: displayName
      groupsAttribute: groups
```

## Keyless CI

A CI job can exchange its OIDC token for a short-lived key of a service account, so pipelines store no secret.
Create a trust rule (`PUT /api/v1/ci-trust/<name>` or `ciTrust` in config as code) naming the issuer, audience,
claim patterns that must all match, the service account and an optional scope. The job then calls
`POST /api/v1/auth/ci/token` with `{"token": "<OIDC token>"}`. For GitHub Actions:

```yaml
ciTrust:
  - name: example-repo-main
    issuer: https://token.actions.githubusercontent.com
    audience: https://registry.example.org
    claims: {repository: example-org/example-repo, ref: refs/heads/main}
    serviceAccount: ci-publisher
    repositories: [libs-release]
    tokenLifetime: 1h
```

## High availability

Run any number of nodes with the same `database` and `storage` settings (S3 or Azure Blob, or a filesystem shared
by every node) behind any HTTP load balancer, without sticky sessions. Give each node a distinct `node.id`. The
load balancer should stream request and response bodies (no buffering) and fail over quickly to healthy nodes;
`deploy/compose/nginx.conf` is a working example. Use `/healthz` for liveness and `/readyz` for readiness: readiness
turns false while a node drains during shutdown.
