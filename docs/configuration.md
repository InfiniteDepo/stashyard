---
title: "Configuration"
description: "Every Stashyard setting as YAML and environment variables: database, S3, Azure Blob or filesystem storage, SSO, LDAP, SCIM, vulnerability gate and replication."
---
# Configuration

A node reads defaults, then an optional YAML file (`stashyard serve -config stashyard.yaml` or
`STASHYARD_CONFIG`), then environment variables, which win. Every string setting below also accepts
`<VARIABLE>_FILE` naming a file that holds the value, for Kubernetes secrets and similar
(for example `STASHYARD_BOOTSTRAP_TOKEN_FILE=/run/secrets/token`). Any string setting, in the file or the
environment, may also be an Azure Key Vault reference, read at startup: see
[Secrets in Azure Key Vault](#secrets-in-azure-key-vault).

Unknown YAML keys are rejected, and all invalid settings are reported at once.

```yaml
node:
  id: node-1                      # STASHYARD_NODE_ID (default: hostname-pid)
server:
  listen: ":8080"                 # STASHYARD_LISTEN
  shutdownTimeout: 30s            # STASHYARD_SHUTDOWN_TIMEOUT: time to drain requests on shutdown
  readHeaderTimeout: 10s          # STASHYARD_READ_HEADER_TIMEOUT
  idleTimeout: 120s               # STASHYARD_IDLE_TIMEOUT: close a kept-alive connection idle this long
  stallTimeout: 60s               # STASHYARD_STALL_TIMEOUT: cut off a client moving under stallMinBytes in this long; 0s: off
  stallMinBytes: 1024             # STASHYARD_STALL_MIN_BYTES
  maxConnections: 10000           # STASHYARD_MAX_CONNECTIONS: connections open at once; more wait; 0: no cap
  requestRate: {perSecond: 0, burst: 0}   # STASHYARD_REQUEST_RATE_PER_SECOND, _BURST: per client address; 0: off
  maxInFlight: 0                  # STASHYARD_MAX_IN_FLIGHT: requests handled at once (503 past it); 0: no cap
  clientIPv6PrefixBits: 64        # STASHYARD_CLIENT_IPV6_PREFIX_BITS: IPv6 prefix the per-address limits count as one client
  publicURL: https://registry.example.org   # STASHYARD_PUBLIC_URL: external base URL; needed for single sign-on
  trustProxyHeaders: false        # STASHYARD_TRUST_PROXY_HEADERS: client IP = last X-Forwarded-For entry; turn on behind a LB
  serverTiming: false             # STASHYARD_SERVER_TIMING: a Server-Timing header with each answer's phases (for diagnosis)
log:
  level: info                     # STASHYARD_LOG_LEVEL: debug, info, warn, error
  format: json                    # STASHYARD_LOG_FORMAT: json, text
metrics:                          # Prometheus metrics (docs/observability.md)
  enabled: true                   # STASHYARD_METRICS_ENABLED: serve /metrics
  listen: ""                      # STASHYARD_METRICS_ADDR: serve /metrics on its own address (e.g. ":9090"), not the main port
  public: false                   # STASHYARD_METRICS_PUBLIC: on the main port, let anyone scrape (default: token or admin)
  token: ""                       # STASHYARD_METRICS_TOKEN: bearer token for scrapes (required on the metrics port if set)
database:
  url: postgres://stashyard:secret@db.example.org:5432/stashyard   # STASHYARD_DATABASE_URL (required); may list
                                  # several hosts (db-a.example.org,db-b.example.org): the writable one is used
  maxConns: 32                    # STASHYARD_DATABASE_MAX_CONNS
  autoMigrate: true               # STASHYARD_DATABASE_AUTO_MIGRATE
  tcpUserTimeout: 15s             # STASHYARD_DATABASE_TCP_USER_TIMEOUT: drop a connection whose sent data stays
                                  # unacknowledged this long (Linux), so requests waiting on a vanished server fail
                                  # and are retried; see High availability, "Database failover"
  entraAuth: false                # STASHYARD_DATABASE_ENTRA_AUTH: sign in to Azure Database for PostgreSQL with a
                                  # Microsoft Entra token (see "Azure Database for PostgreSQL with Entra ID")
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
  cache:                          # optional local disk cache of hot blobs on each node (see "Blob disk cache")
    path: ""                      # STASHYARD_BLOB_CACHE_PATH: a local directory; empty (default) turns the cache off
    maxSize: 0                    # STASHYARD_BLOB_CACHE_MAX_SIZE: e.g. 50GiB or 500MB; required with a path
auth:
  initialAdmin:                   # created at startup when no enabled admin exists
    username: admin               # STASHYARD_ADMIN_USERNAME
    password: ""                  # STASHYARD_ADMIN_PASSWORD (12+ characters; use STASHYARD_ADMIN_PASSWORD_FILE)
  bootstrapToken: ""              # STASHYARD_BOOTSTRAP_TOKEN: break-glass admin credential; leave empty normally (warns under 32 characters)
  sessionTTL: 12h                 # STASHYARD_SESSION_TTL: portal session lifetime
  tokens:                         # API key policy, editable at run time; groups override both lifetimes (see "API key lifetimes")
    maxLifetime: 365d             # STASHYARD_TOKEN_MAX_LIFETIME
    defaultLifetime: 90d          # STASHYARD_TOKEN_DEFAULT_LIFETIME
    allowNonExpiring: false       # STASHYARD_TOKEN_ALLOW_NON_EXPIRING
    ssoInactivityLimit: 90d       # STASHYARD_TOKEN_SSO_INACTIVITY_LIMIT: 0 turns it off; see "Users removed at the identity provider"
  keyUse:                         # audit API key use pattern changes; see "API key use patterns"
    newNetwork: true              # STASHYARD_KEY_USE_NEW_NETWORK: a use from a network none of the key's last 16 was
    idleAfter: 30d                # STASHYARD_KEY_USE_IDLE_AFTER: the first use after this long idle; 0 turns it off
    ipv4Prefix: 24                # network sizes compared (8-32 and 16-128)
    ipv6Prefix: 64
    writeInterval: 1m             # STASHYARD_KEY_USE_WRITE_INTERVAL: one "last used" write per key per interval per node
  oidc: []                        # OpenID Connect providers, see "Single sign-on" below
  saml: []                        # SAML 2.0 providers
  github: []                      # GitHub OAuth apps, see "Sign in with GitHub" below
  passwordChecks:                 # the cost of password sign-ins, see "Denial-of-service protection" below
    failuresPerMinute: 30         # STASHYARD_AUTH_PASSWORD_FAILURES_PER_MINUTE: per client address; 0: off
    failureBurst: 10              # STASHYARD_AUTH_PASSWORD_FAILURE_BURST
    maxConcurrent: 0              # STASHYARD_AUTH_PASSWORD_MAX_CONCURRENT: checks at once; 0: the number of CPUs
    maxWait: 5s                   # STASHYARD_AUTH_PASSWORD_MAX_WAIT: wait for a free check before answering 503
    maxPerAddress: 8              # STASHYARD_AUTH_PASSWORD_MAX_PER_ADDRESS: checks at once per address; default CPUs, at most 8; 0: no cap
    cacheTTL: 5m                  # STASHYARD_AUTH_PASSWORD_CACHE_TTL: remember a successful check (an HMAC, memory only); 0: off
    cacheSize: 50000              # STASHYARD_AUTH_PASSWORD_CACHE_SIZE: checks remembered at once, least recently used out first
  scim:                           # SCIM 2.0 provisioning by OIDC and SAML providers (docs/how-to/scim.md)
    revokeDisabledAfter: 30d      # revoke API keys SCIM disabled with their owner after this long
    tokens: []                    # SCIM tokens from the node configuration: {provider, token or tokenFile}
  ldap:                           # LDAP and Active Directory sign-in, see "LDAP and Active Directory" below
    url: ""                       # STASHYARD_LDAP_URL: ldap://host:389 or ldaps://host:636; empty turns LDAP off
    startTLS: false               # STASHYARD_LDAP_START_TLS
    allowInsecure: false          # STASHYARD_LDAP_ALLOW_INSECURE: allow ldap:// without startTLS (passwords in clear text)
    caFile: ""                    # STASHYARD_LDAP_CA_FILE: PEM CAs for the directory's certificate (default: system)
    bindDN: ""                    # STASHYARD_LDAP_BIND_DN: service account that searches (empty: anonymous)
    bindPassword: ""              # STASHYARD_LDAP_BIND_PASSWORD
    userBaseDN: ""                # STASHYARD_LDAP_USER_BASE_DN (required)
    userFilter: (&(objectClass=person)(uid={username}))   # STASHYARD_LDAP_USER_FILTER
    usernameAttribute: uid
    displayNameAttribute: cn
    emailAttribute: mail
    idAttribute: entryUUID        # stable id across renames (objectGUID on Active Directory)
    groupBaseDN: ""               # STASHYARD_LDAP_GROUP_BASE_DN: empty skips the group search
    groupFilter: (|(member={dn})(uniqueMember={dn})(memberUid={username}))   # STASHYARD_LDAP_GROUP_FILTER
    groupNameAttribute: cn
    memberOfAttribute: ""         # e.g. memberOf: read groups from the user entry too (by name only under groupBaseDN)
    timeout: 10s
smtp:                             # email for API key expiry reminders; empty host: portal reminders only
  host: ""                        # STASHYARD_SMTP_HOST
  port: 587                       # STASHYARD_SMTP_PORT (default 587; 465 with tls: tls, 25 with tls: none)
  tls: starttls                   # STASHYARD_SMTP_TLS: starttls, tls, or none (a relay on the same host only)
  username: ""                    # STASHYARD_SMTP_USERNAME: AUTH PLAIN, over TLS only
  password: ""                    # STASHYARD_SMTP_PASSWORD
  from: ""                        # STASHYARD_SMTP_FROM, e.g. "Stashyard <stashyard@example.org>" (required with a host)
  timeout: 30s
apply:
  file: ""                        # STASHYARD_APPLY_FILE: config-as-code file applied at startup (docs/config-as-code.md)
secrets:
  key: ""                         # STASHYARD_SECRETS_KEY: base64 32-byte key for stored upstream credentials and registry tokens
  previousKeys: []                # STASHYARD_SECRETS_PREVIOUS_KEYS (comma-separated; _FILE: one per line): earlier
                                  # keys, used only to open secrets sealed with them (see "Rotating the master key")
  derivationKey: ""               # STASHYARD_SECRETS_DERIVATION_KEY: derivation key (stashyard admin derivation-key) that
                                  # derived keys come from instead of key's
  allowDerivationChange: ""       # STASHYARD_SECRETS_ALLOW_DERIVATION_CHANGE: the recorded derivation fingerprint this
                                  # node's derived keys may replace, once (the refusal names it)
  allowMissingKeys: false         # STASHYARD_SECRETS_ALLOW_MISSING_KEYS: start even if stored secrets need a key this node lacks
  keyVaultHostSuffix: ""          # STASHYARD_KEYVAULT_HOST_SUFFIX: one more domain for Key Vault references
gc:
  interval: 1h                    # STASHYARD_GC_INTERVAL
  grace: 24h                      # STASHYARD_GC_GRACE: minimum age of an unreferenced blob before deletion
  uploadGrace: 24h                # STASHYARD_GC_UPLOAD_GRACE: age at which an unfinished upload is abandoned
blob:
  checksums:                      # SHA-1 and MD5 of blobs stored before migration 21 (see "Blob checksums")
    enabled: true                 # STASHYARD_BLOB_CHECKSUMS_ENABLED: false: such blobs get none until uploaded again
    bytesPerSecond: 32MiB         # STASHYARD_BLOB_CHECKSUMS_BYTES_PER_SECOND: read rate from the store, cluster-wide (at least 1MiB)
    interval: 6h                  # STASHYARD_BLOB_CHECKSUMS_INTERVAL: between scheduled runs (at least 1m)
    budget: 10m                   # STASHYARD_BLOB_CHECKSUMS_BUDGET: longest run; an unfinished run continues a minute later
cleanup:
  enabled: true                   # STASHYARD_CLEANUP_ENABLED: false pauses scheduled cleanup runs (docs/cleanup.md)
jobs:
  workers: 4                      # STASHYARD_JOBS_WORKERS
exports:                          # copies of uploads to export targets (see "Export targets")
  workers: 2                      # STASHYARD_EXPORT_WORKERS: exports run at once on this node; 0: leave them to other nodes
  maxAttempts: 10                 # STASHYARD_EXPORT_MAX_ATTEMPTS: tries before an export is marked failed
  backoff: 5s                     # STASHYARD_EXPORT_BACKOFF: delay before the first retry, doubled for each later one
  maxBackoff: 1h                  # STASHYARD_EXPORT_MAX_BACKOFF
  lease: 1m                       # STASHYARD_EXPORT_LEASE: a silent node's running exports move to another node after this
webhooks:                         # deliveries of repository events to webhooks (see "Webhooks")
  workers: 2                      # STASHYARD_WEBHOOK_WORKERS: deliveries made at once on this node; 0: leave them to other nodes
  maxAttempts: 10                 # STASHYARD_WEBHOOK_MAX_ATTEMPTS: tries before a delivery is marked failed
  backoff: 10s                    # STASHYARD_WEBHOOK_BACKOFF: delay before the first retry, doubled for each later one
  maxBackoff: 1h                  # STASHYARD_WEBHOOK_MAX_BACKOFF
  timeout: 10s                    # STASHYARD_WEBHOOK_TIMEOUT: one attempt: connect, send, and the receiver's answer
  lease: 1m                       # STASHYARD_WEBHOOK_LEASE: a silent node's running deliveries move to another node after this
  retention: 720h                 # STASHYARD_WEBHOOK_RETENTION: how long finished deliveries stay in the delivery log
  allowedNetworks: []             # STASHYARD_WEBHOOK_ALLOWED_NETWORKS (comma-separated CIDRs): non-public networks global webhooks may reach
  repositoryAllowedNetworks: []   # STASHYARD_WEBHOOK_REPOSITORY_ALLOWED_NETWORKS: the same for repository webhooks
  allowInsecureHTTP: false        # STASHYARD_WEBHOOK_ALLOW_INSECURE_HTTP: allow http:// outside the allowed networks
replication:                      # cross-site replication (docs/replication.md)
  feedRetention: 168h             # STASHYARD_REPLICATION_FEED_RETENTION: how long feed rows a peer has not read are kept
                                  # (at least 1h); a peer further behind resyncs from a snapshot
  # The replica side: the puller copies repositories declared with local.replica from their home sites.
  pullInterval: 2s                # STASHYARD_REPLICATION_PULL_INTERVAL: how often a caught-up replica asks its home (at least 100ms)
  maxBackoff: 5m                  # STASHYARD_REPLICATION_MAX_BACKOFF: longest wait between failed pulls of a replica
  stallAfter: 6                   # STASHYARD_REPLICATION_STALL_AFTER: failed pulls in a row before a replica shows as stalled
  peerTimeout: 30s                # STASHYARD_REPLICATION_PEER_TIMEOUT: connecting to a home, waiting for its answer's headers,
                                  # a blob transfer without bytes (a document: twice as long); at least 1s. A cut link
                                  # shows as a pull error within 4 x peerTimeout + pullInterval
  reconcileInterval: 6h           # STASHYARD_REPLICATION_RECONCILE_INTERVAL: compare each replica with its home's snapshot
                                  # and repair what differs; 0 turns it off, else at least 1m
  autoResync: true                # STASHYARD_REPLICATION_AUTO_RESYNC: when the home refuses a replica's cursor (410), start
                                  # it again from a snapshot, with an audit entry and a metric; false: stop as diverged
  trashRetention: 720h            # STASHYARD_REPLICATION_TRASH_RETENTION: how long a replicated delete stays in the replica's trash
  prefetch: 4                     # STASHYARD_REPLICATION_PREFETCH: blobs downloaded at once ahead of applying (1-64)
  allowInsecureHTTP: false        # STASHYARD_REPLICATION_ALLOW_INSECURE_HTTP: allow http:// peer URLs (tests only: keys cross in clear)
  clientCertFile: ""              # STASHYARD_REPLICATION_CLIENT_CERT_FILE and
  clientKeyFile: ""               # STASHYARD_REPLICATION_CLIENT_KEY_FILE: a PEM certificate and key for homes that require mTLS
remote:
  timeout: 30s                    # STASHYARD_REMOTE_TIMEOUT: connect + response headers
  stallTimeout: 30s               # STASHYARD_REMOTE_STALL_TIMEOUT: resume a body that stops flowing
  stallMinBytes: 1024             # STASHYARD_REMOTE_STALL_MIN_BYTES: ... or delivers less than this per stallTimeout
  attempts: 4                     # STASHYARD_REMOTE_ATTEMPTS: tries after failures other than rate limits
  rateLimitWait: 2m               # STASHYARD_REMOTE_RATE_LIMIT_WAIT: how long to retry an upstream answering 429/503
                                  # before the client gets a 503 with Retry-After; a remote's rateLimitWait overrides it
  maxLFSObjectSize: 107374182400   # STASHYARD_REMOTE_MAX_LFS_OBJECT_SIZE: bytes (100 GiB); caps a Git LFS object from an upstream
vulnerabilities:                  # the vulnerability gate (docs/vulnerabilities.md)
  policy:                         # global policy; repositories override parts of it; editable at run time
    mode: block                   # STASHYARD_VULN_MODE: block, report-only, off
    severities: [critical, high]  # STASHYARD_VULN_SEVERITIES (comma-separated)
    fixedOnly: null               # null: true for remote repositories, false otherwise
    licenses: {allow: [], deny: []}
    minAge: null                  # e.g. 72h
  exceptionMaxLifetime: 365d      # STASHYARD_VULN_EXCEPTION_MAX_LIFETIME
  osv:
    url: https://osv-vulnerabilities.storage.googleapis.com   # STASHYARD_OSV_URL: OSV export base, a mirror,
                                  # file:///dir for air-gapped installs, or empty to only import through the API
    feeds: [npm, PyPI, Maven, ...] # STASHYARD_OSV_FEEDS (comma-separated OSV ecosystems; default: every format's)
    refreshInterval: 1h           # STASHYARD_OSV_REFRESH_INTERVAL (at least 5m)
  trivyDB:                        # the Trivy DB as a second advisory source (docs/vulnerabilities.md#trivy-db)
    enabled: false                # STASHYARD_TRIVY_DB_ENABLED: import it, checked at every OSV refresh (off: the
                                  # next refresh removes its advisories)
    repository: ghcr.io/aquasecurity/trivy-db:2   # STASHYARD_TRIVY_DB_REPOSITORY: its OCI artifact, or a mirror's
                                  # ("" with no url: uploads only)
    username: ""                  # STASHYARD_TRIVY_DB_USERNAME: for a mirror that needs credentials
    password: ""                  # STASHYARD_TRIVY_DB_PASSWORD
    plainHTTP: false              # STASHYARD_TRIVY_DB_PLAIN_HTTP: reach the mirror over http
    url: ""                       # STASHYARD_TRIVY_DB_URL: file:///path to a db.tar.gz, a trivy.db with its
                                  # metadata.json, or a directory holding both, instead of repository (air-gapped)
    distributions: [redhat, amazon, sles, opensuse-leap]  # STASHYARD_TRIVY_DB_DISTRIBUTIONS (comma-separated;
                                  # rocky and alma too)
    tempDir: ""                   # STASHYARD_TRIVY_DB_TEMP_DIR: the download and extracted DB ($TMPDIR when empty)
  trivy:                          # container image scans (docs/vulnerabilities.md#container-images)
    path: ""                      # STASHYARD_TRIVY_PATH: the trivy executable; empty turns image scans off
                                  # (the container image sets /usr/local/bin/trivy)
    server: ""                    # STASHYARD_TRIVY_SERVER: a Trivy server URL holding the database
    cacheDir: ""                  # STASHYARD_TRIVY_CACHE_DIR: database and cache without a server
    offline: false                # STASHYARD_TRIVY_OFFLINE: never download the database (air-gapped)
    timeout: 10m                  # STASHYARD_TRIVY_TIMEOUT: one scan
    rescanAfter: 24h              # STASHYARD_TRIVY_RESCAN_AFTER: a pull after this rescans in the background
    archives:                     # package archive scans (docs/vulnerabilities.md#package-archives)
      enabled: false              # STASHYARD_TRIVY_SCAN_ARCHIVES: scan jars, npm tarballs, wheels, gems, ... before first served
      maxSize: 536870912          # STASHYARD_TRIVY_ARCHIVE_MAX_SIZE: bytes (512 MiB); larger archives fail the content-scan rule
      maxExtractedSize: 2147483648   # STASHYARD_TRIVY_ARCHIVE_MAX_EXTRACTED_SIZE: bytes (2 GiB) of extracted files
      maxFiles: 100000            # STASHYARD_TRIVY_ARCHIVE_MAX_FILES: entries in one archive
      tempDir: ""                 # STASHYARD_TRIVY_ARCHIVE_TEMP_DIR: where archives are extracted ($TMPDIR when empty)
artifactory:                      # the Artifactory-compatible API under /artifactory/ (docs/artifactory.md)
  enabled: false                  # STASHYARD_ARTIFACTORY_ENABLED: serve it; needs server.publicURL
  version: "7.90.0"               # STASHYARD_ARTIFACTORY_VERSION: the version api/system/version reports
  aliases: {}                     # STASHYARD_ARTIFACTORY_ALIASES (key=name,key2=name2): Artifactory key -> repository
  folderDelete:
    maxFiles: 10000               # STASHYARD_ARTIFACTORY_FOLDER_DELETE_MAX_FILES: a DELETE of a folder with more files is refused (409)
  listing:
    maxEntries: 100000            # STASHYARD_ARTIFACTORY_LISTING_MAX_ENTRIES: a storage listing with more entries is refused (400)
    timeout: 30s                  # STASHYARD_ARTIFACTORY_LISTING_TIMEOUT: a whole listing or folder info; past it, 400 "query too expensive"
  aql:
    maxQueryLength: 6000          # STASHYARD_ARTIFACTORY_AQL_MAX_QUERY_LENGTH: bytes; a longer AQL query is refused (400)
    maxResults: 10000             # STASHYARD_ARTIFACTORY_AQL_MAX_RESULTS: results per answer, and the default .limit
    timeout: 10s                  # STASHYARD_ARTIFACTORY_AQL_TIMEOUT: the whole request; past it, 400 "query too expensive"
  rate:                           # every request under /artifactory/, per caller and node; past it, 429
    perSecond: 0                  # STASHYARD_ARTIFACTORY_RATE_PER_SECOND: 0: off
    burst: 0                      # STASHYARD_ARTIFACTORY_RATE_BURST
  search:
    rate:                         # api/search/* (AQL and quick searches), on top of rate
      perSecond: 50               # STASHYARD_ARTIFACTORY_SEARCH_RATE_PER_SECOND
      burst: 100                  # STASHYARD_ARTIFACTORY_SEARCH_RATE_BURST
mcp:                              # the MCP endpoint /mcp for AI clients (docs/mcp.md)
  enabled: false                  # STASHYARD_MCP_ENABLED: serve it
  apiKeys: all                    # STASHYARD_MCP_API_KEYS: all, or service (service accounts' keys only)
  rate:                           # per caller (API key) and node; past it, 429
    perSecond: 20                 # STASHYARD_MCP_RATE_PER_SECOND
    burst: 40                     # STASHYARD_MCP_RATE_BURST

formats:
  cocoapods:
    maxUnpackedSize: 4294967296   # STASHYARD_FORMATS_COCOAPODS_MAX_UNPACKED_SIZE: bytes (4 GiB, at least 1 MiB); see below
```

With S3, add a lifecycle rule to the bucket that aborts incomplete multipart uploads after a day
(`AbortIncompleteMultipartUpload`): parts of an upload interrupted by a node crash are not cleaned up otherwise.

Generate a secrets key with `openssl rand -base64 32`. Keep it safe: stored upstream credentials cannot be decrypted
without it. Single sign-on also needs it (login state is signed with a key derived from it), as do anonymous Docker
pulls (registry tokens are sealed with it), and every node must use the same key.

**Master key rotation.** Every stored secret (upstream passwords, export target credentials, webhook secrets,
identity provider tokens, replication peer keys, apk signing keys, Composer GitHub tokens) is encrypted with its own
data key, and the data key is encrypted with `secrets.key`, the *current* master key; the stored value records the
ID of the key that wrapped it. `secrets.previousKeys` lists earlier master keys: they only decrypt secrets sealed with
them, and new secrets always use `secrets.key`. `stashyard admin rewrap` re-wraps every stored data key with the current key, and
`stashyard_secrets_on_old_keys` counts what still needs a previous key; see
[Rotating the master key](how-to/rotate-master-key.md). A key's ID is 8 hex digits of an HMAC keyed with the key
(`stashyard admin key-id` prints it); nodes log the IDs of their keys at startup. A node whose configuration lacks a
key that stored secrets need refuses to start and names the key's ID, rather than failing to decrypt them later;
`secrets.allowMissingKeys: true` starts it anyway, for a key that is lost (the secrets sealed with it then fail
until they are set again).

apt and rpm signing keys, sign-in state, and short-lived upload and registry tokens are *derived* from the master
key, not stored. Set `secrets.derivationKey` to keep them when `secrets.key` changes: with the old key's derivation
key there (`stashyard admin derivation-key` prints it from the old key; it does not open anything sealed with the
old key), apt and rpm clients keep trusting the repositories' signing keys. The cluster records a fingerprint of
its derivation key, and a node whose derivation key differs refuses to start, naming the recorded fingerprint;
`secrets.allowDerivationChange: <that fingerprint>` lets it replace that fingerprint, once (any node with yet
another derivation key then refuses again). A master key given as `derivationKey` is still
accepted, with a warning.

**HSTS.** When `server.publicURL` is `https://...` (a proxy or load balancer terminates TLS) or a request arrives
over TLS, every response carries `Strict-Transport-Security: max-age=31536000; includeSubDomains`: browsers then use
https only, for a year, for that host and its subdomains. Set `publicURL` to `https://` only when every subdomain is
served over https too. Every response also carries `X-Content-Type-Options: nosniff`.

Durations use Go syntax (`90m`, `12h`); API key lifetimes also accept days (`30d`, `365d`).

OpenTelemetry tracing is configured with the standard `OTEL_*` environment variables, not in this file: it is on
when `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) is set. See
[observability](observability.md).

## Request size limits

**Set `local.maxUploadSize` on every local repository.** It caps a single upload, in bytes; the default, `0`,
means no limit, so one upload can fill the storage up to the repository's [quota](#storage-quotas) (or, without
one, the bucket or disk). Set it to the largest artifact the repository should take (`5368709120` for 5 GiB, say),
in the repository's settings, through [config as code](config-as-code.md), `/api/v1` or the
[Terraform provider](terraform-provider.md):

```yaml
repositories:
  - name: libs
    format: maven
    kind: local
    local:
      maxUploadSize: 1073741824   # 1 GiB
```

The other request bodies are bounded by the server itself:

- Every request under `/api/` and `/scim/` may carry at most 10 MiB; reading past that fails, and the request is
  refused (`413`, or `400` from a JSON endpoint). Most endpoints take much less (1 MiB of JSON). Two take more,
  each bounded by its own limit: build info (`POST /api/v1/builds`, 16 MiB) and a vulnerability feed's import
  (`POST /api/v1/vulnerabilities/import`, 4 GiB).
- Packages are checked as they are published, and those checks read compressed archives within fixed limits on the
  unpacked size and the number of entries: an archive past them is refused.

An uploaded CocoaPods `.tar.gz` is decompressed until its podspec is found, and a gzip stream cannot be skipped
through without decompressing it. `formats.cocoapods.maxUnpackedSize` caps how much it may decompress to on the
way (default 4 GiB); a pod past it is refused with `413`. Put the podspec first in the archive, or raise the cap
for pods with large binary frameworks or debug symbols. A `.zip` pod's podspec is read directly, whatever the
pod's size.

## Denial-of-service protection

Each node bounds what one client, or all of them together, can take from it. Uploads and downloads of any size
keep working: the limits are on idle time, progress and rates, not on how long a transfer takes.

- **Connections.** A client has `server.readHeaderTimeout` (10s) to send a request's headers, and a kept-alive
  connection with no new request closes after `server.idleTimeout` (120s). At most `server.maxConnections` (10,000)
  connections are open at once; more wait in the kernel's queue until one closes. Raise it with the node's file
  descriptor limit (`ulimit -n`) if it serves more clients at once.
- **Transfers.** While the server waits on a client, to read its request body or to send it the response, the
  client must move at least `server.stallMinBytes` (1 KiB) every `server.stallTimeout` (60s), or its connection is
  cut. Time the server spends on its own work (fetching from an upstream, writing to storage) does not count.
  `0s` turns it off.
- **Password sign-ins.** Checking a password costs about 80 ms of CPU (bcrypt) or an LDAP bind, for a
  user that exists or not. Each client address may fail `auth.passwordChecks.failuresPerMinute` (30) checks a
  minute, in bursts of `failureBurst` (10); past that, its password sign-ins, on `/api/v1/auth/login`, the Docker
  token endpoint, password changes and Basic authentication anywhere, answer `429` with `Retry-After` until the
  budget refills, even with the right password; checks that succeed cost nothing. One address runs at most
  `maxPerAddress` checks at once (the number of CPUs, at most 8), and the node at most `maxConcurrent` (the number of
  CPUs); more wait up to `maxWait` (5s), then answer `429` and `503` respectively. API keys and portal sessions are
  never counted: use API keys for automation. Many users behind one NAT share an address and its budget. Failed
  bootstrap-token checks (when `auth.bootstrapToken` is set) and invalid CI tokens on `/api/v1/auth/ci/token`
  (tokens that do not parse, whose issuer no trust rule names, or that do not verify) have a budget of their own,
  with the same rates, and are refused with `429` past it; a CI token that verifies but matches no rule is not
  counted. The two budgets are separate: junk tokens never stop password sign-ins, nor failed passwords CI tokens.
- **Remembered sign-ins.** Package managers send Basic authentication on every request, so each node remembers a
  successful password check for `auth.passwordChecks.cacheTTL` (5m), up to `cacheSize` (50,000) at a time, and
  answers the same credentials again without bcrypt or an LDAP bind; parallel requests with the same credentials
  wait for one check. Of the credentials, only an HMAC of the username and password is kept, under a random key made
  when the process starts, in memory only: never written, logged or shared between nodes. Failed checks are never remembered, and a
  remembered check is used only within the failure budget above. Each use re-reads the user and compares their stored password
  hash with the one checked, so a user disabled, locked, deleted or given a new password on any node is refused at
  once. For directory (LDAP) users an entry lasts at most a minute, as the directory's own answers do, so a password
  change, disable or group change in the directory takes effect within a minute. `0s` turns it off, at
  the cost of a full check on every request.
- **Path patterns.** Include, exclude, overwrite and cleanup rules are matched in time linear in the pattern and the
  path. A pattern may be at most 1,024 bytes with 64 wildcards.
- **Upstreams.** A remote repository's upstream must deliver at least `remote.stallMinBytes` (1 KiB) every
  `remote.stallTimeout` (30s) of waiting on it, or the download is aborted and resumed with a Range request, up to
  `remote.attempts` tries.
- **Optional node-wide limits**, off by default: `server.requestRate` (`perSecond`, `burst`) is a request budget
  per client address (`429` past it), and `server.maxInFlight` caps the requests handled at once (`503` after a
  2-second wait). Both run before authentication. `/healthz`, `/readyz` and `/metrics` are never limited. They are
  per node: a cluster of N nodes allows N times as much. A rate limit at the load balancer, which sees every node's
  traffic, is often the better place.
- **Client addresses.** Every limit per address uses the connection's address, or, with
  `server.trustProxyHeaders`, the last entry of the last `X-Forwarded-For` header line. Turn that on only behind a
  load balancer that appends it. **Behind a load balancer, turn it on**: without it, every client shares the
  balancer's address, and so one budget and one cap on checks at once.
  IPv6 addresses count by their `server.clientIPv6PrefixBits` prefix (`/64`), since one client usually holds a
  whole one; IPv4 addresses count one by one. Each node tracks at most 100,000 addresses per limit; past that, it
  forgets an arbitrary one.
- **Phase timings.** `server.serverTiming` (`STASHYARD_SERVER_TIMING`, off by default) adds a `Server-Timing`
  header to answers: how long their phases took, such as an upload's `body` (read, hashed and written), `fsync`,
  `dirsync`, `db-begin` (a pool connection), `db-work` and `db-commit`, and `total`. Phases can nest: the
  `dirsync` of moving an upload into place happens inside the transaction, so it is counted in `db-work` too. The
  header holds the phases that ended before the answer's status was sent (all of an upload's do), and `total` is
  the time from the start of the request to the end of the last of them, not to the end of the answer; an answer
  sent before any phase ended has no header. It is for finding where a slow request spends its time; leave it off
  otherwise, since it tells any caller how long the server's work takes.

Request bodies and archives are bounded too ([request size limits](#request-size-limits)).

## Remote repositories

Remote repositories follow an upstream's redirects, but never from https to plain http, never with the upstream's
credentials to another host, and never to another host that is not a public address (loopback, private,
link-local, shared `100.64.0.0/10`, `0.0.0.0/8`, benchmarking `198.18.0.0/15`, reserved `240.0.0.0/4`, or the IPv6
forms that embed an IPv4 address: NAT64 `64:ff9b::/96`, 6to4 `2002::/16` and Teredo `2001::/32`): an upstream must
not point the server at its own network. A redirect to an internal address is still followed when it goes to the upstream's own host
(any port), to a host in the remote's `remote.fileHosts`, or when the upstream itself is on an internal address:
an internal Nexus, Harbor or Artifactory may redirect downloads to internal object storage (MinIO, an S3 VPC
endpoint). For a public upstream that redirects to an internal host, list that host in `remote.fileHosts`.

The check runs again on the address each connection actually dials, so a name that resolves to a public address
when it is checked and to an internal one when it is dialled is refused too. This covers remote repositories,
Docker token realms and the Trivy database download. With an HTTP proxy (`HTTPS_PROXY`, `HTTP_PROXY`), the server
dials only the proxy, and the proxy resolves and connects to the upstream: the server can check the names it is
given, but not the address the proxy connects to. Behind a proxy, have the proxy refuse internal destinations
(loopback, private, link-local such as 169.254.169.254, and your own networks). Hosts in `NO_PROXY` are dialled
directly and checked.

### Upstream rate limits

Remote repositories retry an upstream that answers `5xx` or fails to connect up to `remote.attempts` tries, with
backoff. A `429 Too Many Requests` or `503 Service Unavailable` is a rate limit instead: it is retried for as long as
the rate-limit wait allows: the repository's own `remote.rateLimitWait` (API, portal or config as code), or else
this file's `remote.rateLimitWait` (2 minutes by default). Each retry comes after the wait its `Retry-After`
asks for (seconds or an HTTP date) or, without one, after an exponential backoff with jitter (1s, 2s, 4s ... up to
30s). The backoff is kept per upstream host (and, for a remote with credentials, per remote: an upstream may limit
anonymous clients only) and shared by every request on the node: while a host backs off, new requests to it wait for
the end of the backoff instead of asking it, then one goes first and the others follow once it gets through. A
download waits without holding a database connection or its cluster-wide lock (except a rate limit met after its
file came in, such as on a checksum file, which is waited out in place rather than downloading the file again, for at
most 15 seconds, by at most a quarter of these downloads at once and only while a client still waits for it); at
most half of `database.maxConns` downloads wait for rate limits at once, and at most half of those for one host;
further ones get the `503` described below at once.
A caller that disconnects stops waiting at once, and so does the download once no caller is left. Cached metadata
past its TTL (an npm packument, a Docker tag, an index) is not waited for: while the upstream rate limits, the
cached copy is served at once.

When the upstream asks for longer than the time left (a `Retry-After` past it, or a backoff that would end after
it), the request fails at once with `503 Service Unavailable` and a `Retry-After` of the time the upstream still
asks for, so clients back off too; the message names no upstream detail. A request that arrives while the host
backs off for longer than it may wait fails the same way at once, without asking the host. A `Retry-After` over an
hour counts as an hour. Nodes waiting for another node's fetch of the same file get
its rate limit too. Rate-limit answers are counted in `stashyard_upstream_rate_limited_total` by host. Clients'
own timeouts should allow for the wait: Gradle's and pip's defaults (30s and 15s) are shorter than it, while Maven's,
npm's and most others' are longer.

Some upstreams answer a rate-limited client with `200` and an error page instead of the file: Maven Central sends
`Your ip has exceeded rate limits` as the body of an existing jar. A small heuristic recognises such answers, never
caches them, and counts them in `stashyard_upstream_error_pages_total`. A known rate-limit text is handled like a
`429` (waited out as above, a `503` with `Retry-After` if the rate limit outlasts the wait); any other page (a soft
`404`, a login or captcha page) is a failed attempt like a `502`, retried up to `remote.attempts`:

- a body that starts with a known rate-limit text (today Maven Central's), or, for a binary archive or a checksum
  file, holds one in its first 4 KiB (a `.pom` or other document that merely mentions the text is left alone);
- for a file whose extension names a binary archive (`.jar`, `.war`, `.ear`, `.aar`, `.zip`, `.tgz`, `.gz`,
  `.bz2`, `.xz`, `.zst`, `.tar`, `.whl`, `.egg`, `.nupkg`, `.snupkg`, `.gem`, `.crate`, `.deb`, `.udeb`, `.rpm`,
  `.apk`, `.conda`, `.box`, `.rz`): a body that starts with HTML markup, or a `text/html` or `text/plain` answer
  whose first bytes are text. Archives start with binary magic numbers, so a real archive a server labels
  `text/plain` still passes.

It is deliberately not a content sniffer. Behind it, every format whose files are kept for good checks them against
the checksums its upstream publishes (npm `integrity`, PyPI `sha256`, Maven `.sha256` or `.sha1`, Helm and Cargo
digests, and so on) and fails with a `502` rather than cache a file it cannot check. A Maven upstream that publishes
no checksum for a file (`404` or `410` on each, or `401`/`403` as object stores answer for a missing object) is the exception: the file is cached unverified, logged, and counted
in `stashyard_upstream_unverified_total`. Formats whose upstreams publish no checksum (generic, NuGet's flat
container, Composer dists, CocoaPods sources, Terraform modules) rely on the heuristic alone.

When nodes of a cluster ask for the same uncached file at once, one fetches it and the others wait; if that fetch
fails (an upstream `404`, say), the waiting callers on every node get its result instead of asking the upstream
again. Failures are not cached: the next request tries again.

## Users, API keys and permissions

On first start, set `STASHYARD_ADMIN_PASSWORD` to create the `admin` user. If every admin is later disabled or
deleted, the next start re-creates or re-enables it with that password. To recover without it, run
`stashyard admin reset-password <user>` on a machine with the node configuration; it works directly against the
database.

**Setting a password revokes the user's API keys.** An admin's reset (`PUT /api/v1/users/{name}/password`), a
user's own change (`POST /api/v1/auth/password`) and `stashyard admin reset-password` end the user's sessions and
delete every API key they own, on every node at once: a password is changed when someone else may know it, and keys
made with it would outlive it. Send `"revokeKeys": false` with either API request to keep the keys (a routine
rotation, say); the audit entry (`user.password`) records how many keys went (`keysRevoked`). Disabling a user stops
their keys without deleting them.

Usernames are 1-256 characters of `a-z`, `0-9`, `.`, `_`, `@`, `+` and `-`, starting with a letter or digit, for
every kind of user, so email addresses work as usernames.

Credentials, in every API and package client:

- API keys (`sy_...`) as a bearer token, or as the password of HTTP basic auth with any username. Users create
  their own with `POST /api/v1/tokens` or `stashyard login`; keys never exceed their owner's permissions and can be
  narrowed to repositories and to read-only.
- Local username and password over HTTP basic auth. Ten failed attempts lock the account for 15 minutes. With LDAP
  configured, directory users' usernames and passwords work the same way (the directory's own lockout policy
  applies to them).
- Portal sessions (`POST /api/v1/auth/login` or single sign-on). Requests that change state with a session cookie
  must send the `X-Stashyard-Request: 1` header.

Wrong or expired credentials get `401`; they are never treated as anonymous. Anonymous read is off unless a
repository sets `anonymousRead: true`. Grant access with permission targets (`/api/v1/permissions`,
`stashyard admin permissions put`, or [config as code](config-as-code.md)). Actions are `read`, `annotate`,
`deploy`, `delete`, `manage` (implies all) and `scan-exception`; every action implies `read`. A target may also
list build-name patterns (`builds`), which its grants apply to as [build permissions](how-to/builds.md#permissions),
and a grant may go to `everyone: true` (every signed-in user) instead of a user or a group.

### API key lifetimes

A key expires when its creator says (`expiresAt` or `expiresIn`), up to the creator's maximum lifetime, or after
their default lifetime when they do not say. Both come from the global policy (`auth.tokens.maxLifetime` and
`defaultLifetime`, one year and 90 days by default) unless a group overrides them with `tokenMaxLifetime` and
`tokenDefaultLifetime` (portal Groups page, `stashyard admin groups put -token-max-lifetime 90d
-token-default-lifetime 30d`, or [config as code](config-as-code.md)):

1. The groups that count are the user's groups, manual and from single sign-on, and for a service account its owner
   group.
2. Maximum: the largest `tokenMaxLifetime` among those groups, if any sets one; otherwise the global maximum. A group
   can lower the maximum as well as raise it.
3. Default: the largest `tokenDefaultLifetime` among those groups, if any sets one; otherwise the global default.
4. The default is capped at the maximum. A group's own default may not exceed its own maximum.

For example, with the global maximum of 365 days and default of 90 days, a member of `contractors` (`tokenMaxLifetime: 90d`) and `ci`
(`tokenDefaultLifetime: 30d`) may choose up to 90 days and gets 30 days by default. Non-expiring keys follow
`allowNonExpiring` only. Changing a group's lifetimes affects keys created afterwards, not existing ones.

API keys expire (90 days by default). Their owners see a banner in the portal from 30 days before a key expires,
and, with `smtp` configured, get an email 30 days and 7 days before. Each reminder is sent once per key and expiry
date, whichever node sends it, to the key's owner: for a [service account's keys](how-to/service-accounts.md#expiry-and-reminders),
the service account's own email address; a key created with a lifetime shorter than a threshold gets no reminder for it, and
rotating a key renews its expiry and its reminders (with an API key rather than a session, a key rotating itself keeps its expiry, and one rotating another key gives
it no later expiry than its own). Users need an email address (set by an admin, or from single
sign-on or LDAP) to get email. A node looks for due reminders every hour.

### API key use patterns

Each key records when it was last used, from which address, and the networks of its last 16 uses (IPv4 /24 and IPv6
/64 by default; admins see them in `GET /api/v1/admin/tokens` and `GET /api/v1/tokens`). A change in how a key is
used gets a `token.use-pattern` entry in the audit log, with the key's owner as actor and target, the client
address, and in `details` the key (`token`, `name`), the `reasons` and the key's previous state:

- `new-network`: the key was used from a network none of its last 16 uses came from (`network`, `knownNetworks`,
  `lastUsedIP`). A key's first use only records its network.
- `idle`: the key was used after being idle for `auth.keyUse.idleAfter` (30 days by default; `lastUsedAt`,
  `idleFor`).

Find them with `GET /api/v1/audit?action=token.use-pattern` or the portal's audit log. Recording use costs requests
nothing: each node keeps in memory when it last recorded each key and from which network, and writes to the
database in the background, at most once per key per `writeInterval` (one minute) plus once for each new network.
When several nodes see the same change at once, the database decides, so it is audited once.

**What is kept, and for how long.** These are personal data in many jurisdictions; plan retention accordingly.

| Data | Where | Kept until |
| --- | --- | --- |
| A key's last client address (`lastUsedIP`) and last use time | `tokens` | the key is revoked, or 30 days after it expires |
| The networks of a key's last 16 uses (`knownNetworks`, e.g. `192.0.2.0/24`) | `tokens` | the same; older networks drop out as new ones are added |
| The client address of every audited action, including `token.use-pattern` | `audit_log` (`ip`) | never deleted by Stashyard |
| A use pattern change's details: network, `knownNetworks`, `lastUsedIP`, `lastUsedAt`, `idleFor` | `audit_log` (`details`) | never deleted by Stashyard |
| A portal session's client address and user agent | `sessions` | the session ends or expires |
| Which networks a node recently recorded each key's use from | each node's memory | one `writeInterval`; lost on restart |

The audit log is append-only: Stashyard never deletes from it, so its entries, with their addresses, stay until you
remove them. Export it (`GET /api/v1/audit?format=jsonl`) to your archive and delete old rows from `audit_log`
directly in PostgreSQL if your retention policy requires it. Smaller `ipv4Prefix` and `ipv6Prefix` values make
`knownNetworks` and the audited networks less precise; they do not change `lastUsedIP` or the audit `ip`. With
`newNetwork: false` and `idleAfter: 0`, no `token.use-pattern` entries are written, though keys still record their
networks.

## Single sign-on

Set `server.publicURL` and `secrets.key`, then add providers (OpenID Connect, SAML 2.0 or GitHub). Users are created at their first sign-in; their SSO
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
      scimUserNameClaim: ""               # unset: SCIM users bind by externalId only (docs/how-to/scim.md)
      refreshCheck: false                 # keep refresh tokens and check users hourly; see below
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
      scimUserNameAttribute: ""           # default: the NameID; matches SCIM userName (docs/how-to/scim.md)
```

The provider can also create, disable and delete users and groups ahead of sign-in through
[SCIM provisioning](how-to/scim.md).

### Sign in with GitHub

GitHub has no OpenID Connect for people, so Stashyard signs in with a GitHub OAuth app directly; no OIDC bridge is
needed. Register an OAuth app on GitHub (or GitHub Enterprise Server) with the callback URL
`<publicURL>/api/v1/auth/github/<name>/callback`, then:

```yaml
auth:
  github:
    - name: github                        # default; URL-safe
      displayName: GitHub                 # default
      clientID: 00000000000000000000
      clientSecretFile: /run/secrets/github-client-secret   # or clientSecret; either may be a keyvault: reference
      url: https://github.com             # default; your GitHub Enterprise Server address otherwise
      apiURL: https://api.github.com      # default; <url>/api/v3 for any other url
      allowedOrganizations: [example-org] # only members of one of these organizations
      allowedTeams: [example-org/platform]  # only members of one of these teams; with both, both apply
      allowedUsers: ["example-user:4242"] # these accounts too, by numeric id: <login>:<id>, or <login> to resolve
      allowAnyAccount: false              # on github.com, required (true) to run with no list
      membershipCheck: false              # keep the OAuth token and re-check the lists hourly (needs secrets.key)
```

Sign-in uses the `state` parameter and PKCE (S256), and asks for the `read:user`, `user:email` and `read:org`
scopes. The user is identified by their GitHub account id, so a renamed account stays the same Stashyard user; the
username is the GitHub login at the first sign-in. The email address is the account's **verified primary** address:
an account without one cannot sign in, and the public profile address is never used. On github.com, where anyone
can create an account, a provider with none of `allowedOrganizations`, `allowedTeams` and `allowedUsers` refuses
to start unless `allowAnyAccount: true` is set. An account that fails the lists is refused before a Stashyard user
is created for it. The OAuth token is revoked as soon as the sign-in has read what it needs, unless
`membershipCheck` is on (see "Users removed at the identity provider").

Only allowed organizations and teams map to groups, and under the provider's own prefix, because anyone can create
a GitHub organization of any name: `github:<provider>:<org>` for a member of an organization in
`allowedOrganizations`, and `github:<provider>:<org>/<team-slug>` for a team in `allowedTeams` or in an allowed
organization. A group whose `externalNames` contain `github:github:example-org` gets every member of that
organization, one with `github:github:example-org/platform` the members of that team. An organization named like
another provider's group (say `admins`) never matches it. Organizations that restrict OAuth app access must approve
the app, or their memberships are not visible.

`allowedUsers` admits single accounts, whatever their organizations: an account must be in `allowedUsers` or pass
the organization and team lists (with `allowedUsers` and no organization or team list, only the listed accounts
can sign in). Accounts are matched by their numeric GitHub id, never by login, so a listed account that is renamed
still signs in, and a new account that later takes a listed login does not. Write each entry as `<login>:<id>`;
the login is only a reminder. An entry with just `<login>` is resolved to the id of the account holding that login
when the server starts (`GET /users/<login>`), and the node logs the `<login>:<id>` entry to pin in the
configuration. Until a login resolves (GitHub unreachable, no such account), it admits nobody; a node retries at
most once a minute when someone signs in. Pin entries: an unpinned login is resolved again on every start, after
which it would match whoever holds the login by then. Find an account's id at
`https://api.github.com/users/<login>`.

A personal server, where only your own GitHub account may sign in:

```yaml
auth:
  github:
    - clientID: 00000000000000000000
      clientSecretFile: /run/secrets/github-client-secret
      allowedUsers: ["example-user:4242"]   # your login and account id
```

### Users removed at the identity provider

Stashyard learns that a user was removed (or disabled) at their identity provider only when it asks the provider.
A removed user cannot sign in again, but API keys do not go through the provider, so Stashyard checks in three ways:

- **OIDC token refresh** (`refreshCheck: true` on an OIDC provider): sign-in asks for `offline_access` and keeps
  the user's refresh token, encrypted with `secrets.key`. Every hour one node refreshes each stored token and
  keeps the rotated one. If the provider answers `invalid_grant` (the user is removed or disabled, or the grant was
  revoked or expired), the user's API keys stop working and their sessions end, until they sign in again. A
  successful refresh counts as the provider vouching for the user. Any other failure (the provider down, a network
  error) is logged and counted in `stashyard_idp_refresh_failures_total`; it does not confirm the user, so if
  refreshes keep failing the inactivity limit below still stops their keys: the check never fails open for good.
  Providers that issue no refresh token are not checked; a warning is logged at sign-in.
- **GitHub membership check** (`membershipCheck: true` on a GitHub provider): sign-in keeps the user's OAuth token,
  encrypted with `secrets.key`, instead of revoking it (signing in again replaces and revokes the previous one).
  Every hour one node reads each user's organizations and teams with their token and applies `allowedOrganizations`,
  `allowedTeams` and `allowedUsers` as at sign-in. A user who no longer passes them, or whose token GitHub refuses
  (they revoked the app's authorization, or the account is gone), is rejected: their API keys stop working and
  their sessions end until they sign in again, and their token is revoked. A user who passes counts as vouched for.
  GitHub being down, rate limiting or any other error is logged and counted in
  `stashyard_idp_refresh_failures_total`, and does not confirm the user, so the inactivity limit still applies: the
  check fails closed. The audit log records a rejection as `user.idp-rejected` by `system`, with the reason. Group
  memberships still change only at sign-in. Organizations that require SAML single sign-on hide their membership
  from a token not authorized for them, which reads as having left; authorize the OAuth app for those
  organizations. Turning the check off forgets the stored tokens at the next run, or at the user's next sign-in.
- **LDAP directory sync**: the hourly sync disables users the directory reports gone or disabled (see below), and
  vouches for the others.
- **Inactivity limit** (`auth.tokens.ssoInactivityLimit`, **90 days** by default): the API keys of SSO users (OIDC,
  SAML, GitHub) and LDAP users stop working when nothing has vouched for them for this long: a sign-in, a
  successful refresh or membership check, or the LDAP sync. They work again after the user signs in. Local users and service accounts
  are not affected. A removed SAML user's keys therefore work for at most 90 days after their last sign-in; set a
  shorter limit to narrow that, or `0` to turn the limit off (not recommended). On upgrade, existing SSO and LDAP
  users count as confirmed at the upgrade, so no one's keys stop at once.

**SCIM closes the gap.** For SAML providers, GitHub providers without `membershipCheck`, and OIDC providers
without `refreshCheck` or without refresh tokens, Stashyard has no way to ask whether a user still exists. A removed
user's keys keep working until the inactivity limit passes (or forever with the limit off), unless an admin
disables the user. With `refreshCheck` or `membershipCheck`, a removal can take up to an hour to be noticed, plus,
for OIDC, however long the provider keeps refresh tokens valid after a removal. With
[SCIM provisioning](how-to/scim.md) (OIDC and SAML providers), the provider tells Stashyard about a removal as it
happens: the user's keys and sessions stop at once on every node. Without SCIM, set `ssoInactivityLimit`, turn on
`refreshCheck` where the provider supports it and `membershipCheck` for GitHub, and disable departing users in
Stashyard as part of offboarding.

## LDAP and Active Directory

With `auth.ldap.url` set, the login form and HTTP basic auth accept directory accounts as well as local ones. A
sign-in binds with the service account, searches `userBaseDN` with `userFilter` (exactly one entry must match),
binds as that entry with the password, and reads the user's groups with `groupFilter` under `groupBaseDN` (and
`memberOfAttribute`, if set). The user is created at their first sign-in, like a single sign-on user, and their
profile and groups are refreshed at every sign-in. A local account always signs in with its local password, never
the directory's.

Passwords travel to the directory, so the connection must be encrypted: use `ldaps://`, or `ldap://` with
`startTLS: true`. A plain `ldap://` URL is refused unless `allowInsecure: true` is set, which is only for a
directory on the same host or a test directory.

Directory groups map to Stashyard groups whose `externalNames` contain the group's name (`groupNameAttribute`,
`cn` by default) or its DN in lower case. Groups read from `memberOfAttribute` carry only a DN: they map by their
name (the value of the first RDN) only when the DN is under `groupBaseDN`, and otherwise by their full DN only.
Otherwise anyone able to create a group named, say, `stashyard-admins` anywhere in the directory could join the
Stashyard group mapped to that name. Without `groupBaseDN`, `memberOf` groups map by DN only.

```yaml
groups:                                   # config as code, or the portal's Groups page
  - name: developers
    externalNames: [developers, "cn=developers,ou=groups,dc=example,dc=org"]
```

For Active Directory:

```yaml
auth:
  ldap:
    url: ldaps://dc1.example.org:636
    bindDN: cn=stashyard,ou=service accounts,dc=example,dc=org
    bindPassword: keyvault:https://example-vault.vault.azure.net/secrets/ldap-bind-password   # or STASHYARD_LDAP_BIND_PASSWORD_FILE
    userBaseDN: ou=staff,dc=example,dc=org
    userFilter: (&(objectClass=user)(sAMAccountName={username}))
    usernameAttribute: sAMAccountName
    displayNameAttribute: displayName
    idAttribute: objectGUID
    groupBaseDN: ou=groups,dc=example,dc=org
    groupFilter: (member:1.2.840.113556.1.4.1941:={dn})   # nested groups
```

Package clients that send a password on every request (npm, Maven, pip) would bind to the directory each time; a
successful sign-in is reused for a minute per node, and a disabled user is refused at once regardless. API keys
avoid the directory altogether and are the better choice for clients and pipelines.

Because API keys do not go through the directory, an hourly job (one node runs it for the cluster) looks every
enabled directory user up with the service account. A user whose entry is gone (or now belongs to someone else,
by `idAttribute`) or, on Active Directory, whose account is disabled (`userAccountControl` bit 2) is disabled in
Stashyard, which stops their API keys and ends their sessions; the audit log records it as `user.disable` by
`system`. OpenLDAP has no standard disabled flag, so there a user counts only once their entry is removed. The job
never enables a user again; an administrator does that in the portal. If the directory cannot be reached or a
search fails, nobody is disabled, and if more than half of at least four directory users would be disabled at
once, the job disables none and logs an error, since that usually means `userBaseDN` or `userFilter` changed.

## Secrets in Azure Key Vault

Any string setting can name a Key Vault secret instead of holding the value, in the file or the environment
(including the values in a Kubernetes Secret that the Helm chart passes as environment variables):

```yaml
secrets:
  key: keyvault:https://example-vault.vault.azure.net/secrets/stashyard-secrets-key
auth:
  initialAdmin:
    password: keyvault:https://example-vault.vault.azure.net/secrets/admin-password/0123456789abcdef0123456789abcdef
```

The reference is `keyvault:` followed by the secret identifier the Azure portal shows, with or without a version
(without, the current version is read). Secrets are read once, at startup; restart the nodes to pick up a new
version. The node signs in with its Azure identity through `DefaultAzureCredential`: workload identity on AKS, a
managed identity on an Azure VM, or `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and a secret or certificate elsewhere. Give
that identity the "Key Vault Secrets User" role on the vault. A secret that cannot be read stops the node from
starting, with the setting it was for in the error.

Since the node sends its Azure token to the vault, a reference must point at a Key Vault domain: a host under
`vault.azure.net`, `vault.azure.cn`, `vault.usgovcloudapi.net` or `managedhsm.azure.net`. For a vault elsewhere
(another sovereign or private cloud), set `secrets.keyVaultHostSuffix` (`STASHYARD_KEYVAULT_HOST_SUFFIX`) to its
domain, e.g. `vault.example.org`.

## Azure Database for PostgreSQL with Entra ID

With `database.entraAuth: true`, the node signs in to Azure Database for PostgreSQL with a Microsoft Entra token
from its Azure identity (the same `DefaultAzureCredential` as above) instead of a password. The URL names the
database role of the identity and no password:

```yaml
database:
  url: postgres://stashyard-identity@example-pg.postgres.database.azure.com:5432/stashyard?sslmode=verify-full
  entraAuth: true
```

The token is sent as the password and is valid for about an hour, so it must only go to the real server: with
`entraAuth` the URL must use `sslmode=verify-full`, which checks the server's certificate and host name and never
falls back to an unencrypted connection; a node with any other `sslmode` (including the default `prefer`) refuses
to start. Azure's server certificates chain to public roots, so the system's CAs verify them; set `sslrootcert` for
a private CA. Each new connection gets a current token; open connections are not affected when a token expires.
[Install on AKS](install/kubernetes-aks.md) shows how to create the role.

## Keyless CI

A CI job can exchange its OIDC token for a short-lived key of a [service account](how-to/service-accounts.md), so
pipelines store no secret. Create a trust rule naming the issuer, audience, claim patterns that must all match, the
service account and an optional scope: in the portal (**Administration** → **CI trust**), with `stashyard admin
ci-trust create` (and `list`, `get`, `update`, `delete`), with `PUT /api/v1/ci-trust/<name>`, or as `ciTrust` in
config as code. The job then calls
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

### Azure DevOps

Azure Pipelines issues OIDC tokens through workload identity federation, for a service connection. Create an
Azure Resource Manager service connection that uses workload identity federation, and note its issuer and
subject, which are shown in the service connection's settings:

| Issuer | Subject | Audience |
| --- | --- | --- |
| `https://vstoken.dev.azure.com/<organization id>` (Azure DevOps issuer) | `sc://<organization>/<project>/<service connection>` | `api://AzureADTokenExchange` |
| `https://login.microsoftonline.com/<tenant id>/v2.0` (Microsoft Entra issuer, newer connections) | `<prefix>/sc/<organization id>/<service connection id>` | `api://AzureADTokenExchange` |

Prefer the Azure DevOps issuer: Microsoft documents that tokens from the Entra issuer are meant to be exchanged
with Microsoft Entra ID only. Stashyard verifies both kinds the same way, against the issuer's published keys. The
audience is fixed by Azure DevOps.

**Use a dedicated service connection whose identity has no Azure role assignments.** The token's audience,
`api://AzureADTokenExchange`, is also what Microsoft Entra ID accepts, so whoever receives the token (Stashyard, or
anyone who intercepts it) could exchange it for the connection's Azure identity while it is valid. An identity
with no roles on any subscription or resource gives that exchange nothing to use.

The token carries no branch or pipeline claims: it identifies only the service connection. Limit which pipelines
and branches may use the connection in Azure DevOps (pipeline permissions, and approvals and checks such as branch
control on the connection), and match the whole subject in the trust rule:

```yaml
ciTrust:
  - name: ado-release
    issuer: https://vstoken.dev.azure.com/00000000-0000-0000-0000-000000000000   # your organization id
    audience: api://AzureADTokenExchange
    claims: {sub: sc://example-org/example-project/stashyard-release}
    serviceAccount: ci-publisher
    repositories: [libs-release]
    tokenLifetime: 1h
  # For a connection with the Entra issuer:
  #   issuer: https://login.microsoftonline.com/<tenant id>/v2.0
  #   claims: {sub: "**/sc/<organization id>/<service connection id>"}
```

In the pipeline, request a token for the service connection from the job's OIDC endpoint, then exchange it:

```yaml
steps:
  - bash: |
      set -euo pipefail
      oidc=$(curl -sSf -X POST -H "Authorization: Bearer $SYSTEM_ACCESSTOKEN" -H "Content-Length: 0" \
        "$SYSTEM_OIDCREQUESTURI?api-version=7.1-preview.1&serviceConnectionId=$SERVICE_CONNECTION_ID" | jq -r .oidcToken)
      key=$(jq -n --arg t "$oidc" '{token: $t}' | curl -sSf -H 'Content-Type: application/json' -d @- \
        https://registry.example.org/api/v1/auth/ci/token | jq -r .token)
      echo "##vso[task.setvariable variable=STASHYARD_TOKEN;issecret=true]$key"
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
      SERVICE_CONNECTION_ID: 00000000-0000-0000-0000-000000000000   # the service connection's id
```

Later steps use `$(STASHYARD_TOKEN)` like any API key, for example as the npm `_authToken` or the password for
`docker login registry.example.org`. The OIDC token is valid for a few minutes; the Stashyard key lives for the
rule's `tokenLifetime` (at most 12 hours).

## Blob disk cache

With S3 or Azure Blob storage, every download reads its bytes from the object store. A node can keep the blobs it
serves most in a local disk cache instead: set `storage.cache.path` to a directory on a local disk (a fast SSD or
an `emptyDir` volume) and `storage.cache.maxSize` to the space it may use. The cache is off by default. On
Kubernetes, the Helm chart's `storage.cache` values set both and add the volume
([chart README](https://github.com/infinitedepo/stashyard/blob/main/deploy/helm/stashyard/README.md),
[AKS](install/kubernetes-aks.md#blob-disk-cache)).

- **What is cached:** a blob enters the cache the first time this node serves it in full from the object store,
  and only if its sha256 and size match. Range requests are served from the cache when the blob is there, but do
  not fill it. Blobs larger than `maxSize` are never cached.
- **Size cap:** the least recently used blobs are evicted to stay under `maxSize`, counting space reserved by
  blobs being written. Leave about a tenth of the volume free beyond `maxSize`: an earlier run's partial files are
  deleted in the background, and blobs filled while the index is rebuilt after a restart are counted before it is.
- **Verification:** full reads from the cache are hashed as they stream, like reads from the object store; a
  cached copy that no longer matches its digest, or cannot be read, fails that download and is removed, so the
  retry reads the object store. Range reads from the cache are not hashed again.
- **Restarts:** the cache is kept. A blob is written under a temporary name (in `stashyard-blob-cache-partial`)
  and renamed into `stashyard-blob-cache` only once it is complete and verified; at every start the partial files
  are deleted, so only complete files are ever found. At start the node serves at once and rebuilds the cache's
  index from the files in the background; until a file is indexed, reads of its blob go to the object store. If
  the files hold more than `maxSize` (it was lowered), those least recently used are deleted, by modification
  time: a hit sets its file's modification time, at most once a minute. Files are not synced to disk when written
  (the cache only saves reads), so after a crash of the machine one could hold less data than its blob, or other
  data. Each file found at start is therefore checked before it is first served, for a full read or a range: its
  size, then its sha256, which reads the whole file once. A file of up to 64 MiB is checked by its first read; a
  larger one is checked in the background (two at a time), and its reads go to the object store until then, so no
  client waits for a large hash. One that does not match is deleted and that read goes to the object store;
  `stashyard_blob_cache_discarded_total` counts these by reason. Files in the cache's
  directories that are not cache entries are deleted; nothing else under `path` is touched. The cache never follows
  a symbolic link under `path`: if `stashyard-blob-cache` or `stashyard-blob-cache-partial` is one, the node moves
  the link aside (not its target), logs a warning and starts with an empty cache, and links inside the cache are
  removed, never read through. `path` itself may be a link.
- **One node per directory:** each node has its own cache, and the node holds a lock file
  (`stashyard-blob-cache.lock`, an exclusive `flock`, or `LockFileEx` on Windows) while it runs. A second node
  started on the same directory serves without the cache and logs a warning. At shutdown, once requests have
  drained, the node stops the cache's background work (the rebuild, checks of kept files, deleting an earlier run's
  partial files), waits for it, and only then releases the lock, so the next process has the directory to itself;
  after a crash the lock goes away with the process. Do not put `path` on a network filesystem: its locks may not be honoured. Blobs are
  content-addressed and never change, so a cached copy can never be stale and nodes need no coordination.
- **Concurrent requests:** while one download fills the cache with a blob, other downloads of it read the object
  store.
- If `path` cannot be used, the node logs a warning and serves without the cache.
- Upload chunks (container image layers pushed in parts) are read once to assemble the blob and never cached.
- `path` must not be inside the filesystem storage directory, or contain it.

Metrics: `stashyard_blob_cache_requests_total{result="hit"|"miss"}`, `stashyard_blob_cache_evictions_total`,
`stashyard_blob_cache_bytes`, `stashyard_blob_cache_entries` and
`stashyard_blob_cache_discarded_total{reason="size"|"digest"|"unreadable"}` ([Observability](observability.md)).

## Blob checksums

Stashyard records the SHA-1 and MD5 of every blob as it is uploaded, next to its sha256, and shows them in the
artifact details (`sha1`, `md5`); clients of the [Artifactory-compatible API](artifactory.md) will compare
them. Blobs stored by a release before migration 21 have none. The `blob.checksums` job gives them theirs, by
reading each such blob once, in full, from the object store:

- **What it reads:** every blob stored before the upgrade, once: in effect the **whole store**. With S3 or Azure
  Blob storage, that is one or more GET requests per blob and every stored byte transferred, billed as requests
  and, unless the nodes run in the same region as the bucket or container, as data transfer (egress). Plan for it
  before upgrading a large store, or turn the job off.
- **How long:** reads are capped at `bytesPerSecond` across the cluster (one run at a time). At the default 32 MiB/s
  that is about 38 days per 100 TiB stored (35 days per 100 TB), and about a tenth longer with the minute's pause
  between runs of `budget`; 1 TiB takes about 9 hours. Raise the rate for a quicker backfill if the store and the
  network can spare it; lower it if downloads slow down while it runs. Opening a blob counts as 64 KiB against
  the rate, so a store of small or missing objects is not flooded with requests either.
- **Progress:** each run continues where the last one stopped, and the job keeps running every minute until it
  has gone round every blob. Then its runs (every `interval`) do nothing for 7 days, after which one pass walks the
  blob table again (in the database, about half a second per million blobs) for blobs that nodes of the earlier
  release stored meanwhile and for failed blobs due for a retry.
  `stashyard_blob_checksums_pending` estimates the blobs left ([Observability](observability.md)).
- **Failures:** a blob whose object is missing, cannot be read, or does not match its sha256 gets no checksums. It
  is recorded and skipped for 7 days, then tried again; `stashyard_blob_checksums_failed_total{reason}` counts
  them. A missing or corrupt object is worth investigating whatever the job does.
- **Turned off** (`enabled: false`), blobs from before the upgrade show no `sha1` or `md5` until the same content
  is uploaded again; everything else works as before.

## Export targets

A generic local repository can copy every uploaded file to Azure Blob containers and S3 buckets, at the same path
under a prefix. Targets are part of the repository (`local.exportTargets`, at most 8), set through the API, the
portal's repository form or [configuration as code](config-as-code.md); the node settings are under `exports`
above. The how-to [Export uploads to Azure Blob or S3](how-to/export-targets.md) walks through both clouds.

```yaml
repositories:
  - name: releases
    format: generic
    kind: local
    local:
      allowOverwrite: true
      exportTargets:
        - name: azure-archive       # 1-63 of a-z, 0-9, '-'; queued exports and secrets follow the name
          type: azure
          account: exampleaccount   # storage account
          container: releases
          prefix: stashyard/        # optional
          deletes: false            # default: deleting a file leaves the copy
          # no credentials: the node's Entra identity (workload or managed identity)
        - name: s3-mirror
          type: s3
          bucket: example-releases
          region: eu-west-1
          deletes: true             # deleting a file in Stashyard deletes the copy
          credentials:
            roleARN: arn:aws:iam::123456789012:role/stashyard-export
```

| Field | Applies to | Meaning |
| --- | --- | --- |
| `name`, `type` | both | identifier, and `azure` or `s3` |
| `account`, `container` | azure | storage account name and container |
| `bucket`, `region` | s3 | bucket, and its region (empty: from the AWS environment) |
| `prefix` | both | put before each path; a trailing `/` is added if missing |
| `endpoint` | both | azure: the account's blob endpoint (default `https://<account>.blob.core.windows.net`); s3: an S3-compatible store (path-style) |
| `deletes` | both | also delete the copy when a file is deleted (default `false`) |
| `credentials.accountKey` / `sasToken` | azure | a storage account key, or a SAS token for the container; without either, `DefaultAzureCredential` |
| `credentials.accessKeyID` / `secretAccessKey` | s3 | static keys; without them, the AWS default chain (environment, IRSA, instance role) |
| `credentials.roleARN` / `externalID` | s3 | a role to assume with STS, with the default chain or the keys above |

Secrets (`accountKey`, `sasToken`, `secretAccessKey`) are stored encrypted with `secrets.key`, like upstream
passwords, and never returned: the API shows `accountKeySet`, `sasTokenSet` and `secretAccessKeySet` instead. On
update, leave a secret out to keep it or send `""` to clear it; secrets carry over only to a target of the same
name and type. Keep them out of configuration-as-code files: set them once through the API or the portal. An
`http://` Azure endpoint is accepted only with an account key (which signs requests but is never sent) or on a
loopback address, since a SAS or Entra token would travel in clear text.

**Guarantees.** An upload, overwrite or deletion queues its exports in the database transaction that commits it,
so a file is never visible in Stashyard without its exports queued, whichever node dies when. Any node exports
queued files (workers claim them with `FOR UPDATE SKIP LOCKED` under a lease, like background jobs). Delivery is
at least once, and idempotent by path and digest: an export writes the file's content, identified by its sha256, to
the key of its path, so writing it again leaves the same object. Normally each change is written once; a node that
dies mid-export loses its lease after `exports.lease` and another node writes the file again, and a node that
cannot reach the database to renew its lease for a whole `exports.lease` stops its exports, so two nodes rarely
write at once. Before writing, a worker checks the export against what the repository holds now (the same content
at the path, or for a deletion no file there) and skips it otherwise, so a failed export retried after a newer
change of the file was exported never writes old content over it. Files are streamed from the object store in
8 MiB parts (larger for files over 78 GiB to S3 or 390 GiB to Azure, to stay within 10,000 parts or 50,000
blocks), never held whole in memory. Every request body carries a
checksum the service verifies (S3: `x-amz-checksum-sha256` on the object or on each multipart part; Azure:
`Content-MD5` on the blob or on each block, and the whole file's MD5 as the blob's `Content-MD5`), the whole content
is checked against its sha256 before the object is completed, and the object's metadata holds the sha256
(`x-amz-meta-sha256`, `x-ms-meta-sha256`). Changes of one file reach a target in order; a newer change supersedes
older ones not yet exported. Failed exports are retried with exponential backoff and jitter; refused credentials or
a missing bucket or container fail at once. After `exports.maxAttempts`, the export is marked failed and kept (with
its content, which garbage collection then keeps too) until it is retried.

Cleanup is exported like any other change: a file cleanup deletes (or moves to the trash) is deleted at targets
with `deletes: true`, and a file restored from the trash is exported again. Uploading a file again with the same content
is an overwrite like any other: it queues its exports again, which rewrite the same objects. Queued and failed exports belong to a target by its name:
changing a target's container, bucket, prefix, endpoint or credentials in place sends its queued exports, and those
retried later, to the new destination, while renaming a target (or removing it) drops its queued and failed
exports, and the renamed target starts empty.

**Not exported:** files that were in the repository before the target was added, a file deleted before its
export ran (the deletion reaches only targets with `deletes`), the older content of a file overwritten before its
export ran, and remote or virtual repositories (a virtual repository's uploads
are exported by its local default deploy target).

## Overwrite rules

A local repository's `local.allowOverwrite` (default `false`) decides whether an upload may replace an existing
artifact; `local.overwriteRules` decides it for the paths or Docker tags its patterns match, set through the API,
the portal's repository form or [configuration as code](config-as-code.md). The rules are tried in order and the
first whose pattern matches decides; `allowOverwrite` decides for paths no rule matches. The same content uploaded
again is not refused, except in npm, where an immutable version is published once, as on the npm registry. The how-to [Overwrite and immutability rules](how-to/overwrite-rules.md) has the pattern
syntax, what each format's rules match, and the format rules they cannot change.

```yaml
repositories:
  - name: containers
    format: docker
    kind: local
    local:
      allowOverwrite: false           # for tags no rule matches
      overwriteRules:                 # first match wins
        - {pattern: "**/latest", allow: true}    # docker rules see <image>/<tag>
        - {pattern: "**/v*", allow: false}
```

A pattern that could never match is refused with `400`: one that is empty, absolute (`/a/**`), ends with `/`,
contains `\`, has an empty, `.` or `..` segment, or has `**` inside a segment (`**.jar`).

## Storage quotas

A local repository can have soft and hard limits on its storage (`local.quota`), set through the API, the portal's
repository form or [configuration as code](config-as-code.md). They take effect on every node at once. The how-to
[Storage usage and quotas](how-to/storage-quotas.md) explains what is counted and how to watch it.

```yaml
repositories:
  - name: team-files
    format: generic
    kind: local
    local:
      quota:
        softBytes: 80000000000      # warn above 80 GB: stored, with a warning header, log line, audit entry and metric
        hardBytes: 100000000000     # refuse uploads that would go above 100 GB, with 413
        softArtifacts: 0            # optional limits on the number of files; 0 or absent is no limit
        hardArtifacts: 500000
```

A soft limit must not be above the hard limit of the same kind. Remote and virtual repositories have no quota (a
virtual repository's uploads count toward its default deploy target's).

## Webhooks

Webhooks send repository events to HTTP endpoints, as signed JSON `POST` requests. A webhook belongs to one
repository (it receives that repository's events; managed by whoever may manage the repository) or is global
(every event; administrators only). Create them in the web portal (a repository's Webhooks tab, and System →
Webhooks) or through the API (`/api/v1/repositories/{name}/webhooks` and `/api/v1/webhooks`); the node settings are under `webhooks` above. The how-to
[Send repository events to webhooks](how-to/webhooks.md) has a walkthrough and receiver code.

| Event | When | `data` |
| --- | --- | --- |
| `artifact.uploaded` | a file is stored at a new path of a local repository (also a file restored from the trash) | `path`, `digest`, `size`, `contentType`, `uploadedBy` |
| `artifact.overwritten` | new content, or new metadata, replaces a file of a local repository (not the same file uploaded again) | as `artifact.uploaded` |
| `artifact.deleted` | a file of a local repository is deleted, by a user or by cleanup | `path` |
| `download.blocked` | the vulnerability gate refuses a download (coalesced, see below) | `path`, `digest`, `purl`, `severity`, `advisories`, `rules`, `actor` |
| `release.created` | a release of a virtual repository is created | `name`, `description`, `createdBy`, `artifactCount`, `artifacts` (the first 100; `artifactsTruncated` when there are more) |
| `user.disabled` | a user is disabled (by an administrator, LDAP sync or configuration as code); global webhooks only | `username` |

A webhook lists the events it wants, or `*` for all. Remote repositories' caches send no artifact events.

**Payload and headers.** The body is
`{"id": <event id>, "event": <type>, "occurredAt": <RFC 3339 UTC>, "repository": <name, if any>, "data": {...}}`.
The event id is the same in every webhook's delivery of one event. Each request carries:

| Header | Value |
| --- | --- |
| `X-Stashyard-Event` | the event type |
| `X-Stashyard-Delivery` | the delivery id (a UUID): the same on every retry of the delivery, so receivers can drop duplicates |
| `X-Stashyard-Timestamp` | when this attempt was signed, in Unix seconds |
| `X-Stashyard-Signature-256` | `sha256=` and the hex HMAC-SHA256 of the signed string, keyed with the webhook's secret |

The signed string is the timestamp, a dot, the delivery id, a dot and the raw body:
`<X-Stashyard-Timestamp>.<X-Stashyard-Delivery>.<body>`. Receivers recompute it, compare in constant time, and
refuse a timestamp more than five minutes from their clock, which stops a captured request from being replayed
later; keeping the delivery ids they have seen for that window stops replays within it too.

**Secrets.** Each webhook has a secret of 16-256 characters. Give one when creating the webhook, or leave it out
and Stashyard generates one (32 random bytes, hex) and returns it in the creation response, the only time it is
shown. It is stored encrypted with `secrets.key` (so webhooks need one) and never returned otherwise. To rotate
it, send a new `secret` with an update; leave it out to keep the current one. Changing a webhook's `url` requires
a new `secret` in the same update (400 otherwise): otherwise anyone who may edit the webhook could point it, with
its pending deliveries, at a server of their own and collect requests signed with a secret the receiver trusts.

**Guarantees.** An upload, overwrite or deletion, a release and disabling a user queue their deliveries in the
database transaction that commits the change, so a committed change is never left unannounced, whichever node
dies when, and a change that rolls back announces nothing. A blocked download changes nothing, so it has no such
transaction: it is recorded after the refusal is sent, in one transaction that writes the vulnerability event log
entry and queues the deliveries together; if the database cannot be reached then, both are lost (and the failure
is logged). Any node delivers queued deliveries (workers claim them with `FOR UPDATE SKIP LOCKED` under a lease
that a heartbeat extends, like exports). Delivery is at least once: a node that dies mid-delivery loses its lease
after `webhooks.lease` and another node sends it again, with the same delivery id, and a node that cannot reach
the database to renew its lease for a whole `webhooks.lease` stops its delivery. Deliveries of one webhook and one
resource (an artifact path, a release, a user) are made in order: a later one waits while an earlier one is
pending or being retried, and goes ahead once the earlier one succeeded or failed for good. Different resources
do not wait for each other. `download.blocked` uses the artifact's resource, so it is ordered with the artifact's
uploads and deletions.

**Repeated blocked downloads.** Anyone may repeat a download of a public repository, so `download.blocked` is
coalesced: a webhook gets at most one per artifact (repository, path and content digest) while one is pending or
being delivered, and then at most one every 5 minutes. Every blocked download is still in the vulnerability event
log (`GET /api/v1/vulnerabilities/events`). An answer other than 2xx, or none within `webhooks.timeout`, is retried with
exponential backoff and jitter; after `webhooks.maxAttempts` the delivery is marked failed. Deliveries to an
address that is not allowed (below) fail at once.

**Delivery log and redelivery.** Every delivery stays in its webhook's log (`GET .../webhooks/{id}/deliveries`)
with its state, attempts, the last answer's status and duration, and the last error, for `webhooks.retention`.
Errors never hold the webhook URL's path, query or credentials, only its scheme and host. A finished delivery,
succeeded or failed, can be redelivered (`POST .../deliveries/{delivery}/redeliver`): that queues a new delivery
with a new delivery id and the same payload, including the event id, after the resource's other pending deliveries.
Disabling a webhook holds its pending deliveries until it is enabled again; deleting it drops them with its log.

**Network access.** Webhook URLs are `https`, without credentials (use the signature instead), and their host is
a DNS name, a dotted-decimal IPv4 address or an IPv6 address (numeric forms such as `2130706433` or `0x7f.1` are
refused). Stashyard refuses to connect to loopback, link-local (where cloud metadata services listen, such as
169.254.169.254), private (RFC 1918, unique local and site-local IPv6), shared (100.64.0.0/10), multicast and
other non-public addresses, including IPv6 forms that embed an IPv4 address. The check runs on the address
actually dialled, after DNS resolution, so a name that resolves to such an address is refused too; a literal
address is also refused when the webhook is saved. Redirects are not followed (a 3xx answer is a failed attempt)
and no HTTP proxy is used. A refused delivery's log entry says only that the address is not allowed, not which
address the name resolved to; the node's log has the details.

To deliver to an internal service, list its network: `webhooks.allowedNetworks` for global webhooks, which only
administrators manage, and `webhooks.repositoryAllowedNetworks` for repository webhooks, which every manager of a
repository can point anywhere it allows. Keep the second one empty, or as narrow as possible: a network listed
only in `allowedNetworks` stays closed to repository managers. Only the listed networks are opened.

`http://` URLs are accepted only for hosts in the webhook's allowed networks, checked when the webhook is saved
(on every address its name resolves to) and on the dialled address of each delivery: public receivers need
`https`, so payloads and signatures are not sent in clear text over the internet. `webhooks.allowInsecureHTTP: true`
lifts that rule (not the address rules).

All webhook changes and redeliveries are in the audit log (`webhook.create`, `webhook.update`, `webhook.delete`,
`webhook.redeliver`), with the URL's scheme and host only.

## Artifactory-compatible API

`artifactory.enabled` turns on the [Artifactory-compatible API](artifactory.md) under `/artifactory/`, for the JFrog
CLI and scripts written for Artifactory. It is off by default; while it is off, every path under `/artifactory/`
answers the plain `404` that any unknown path does. It is node configuration, not a run-time setting, because it
changes routing: set it the same on every node and restart them one at a time. It needs `server.publicURL`, because
answers carry absolute URLs; a node with the gate on and no public URL refuses to start.

`artifactory.aliases` maps Artifactory repository keys to Stashyard repository names, so pipelines keep their keys
(`libs-release-local`, say) while the repository is called something else here:

```yaml
artifactory:
  enabled: true
  aliases:
    libs-release-local: maven-releases
    npm-remote: npmjs
```

```sh
STASHYARD_ARTIFACTORY_ENABLED=true
STASHYARD_ARTIFACTORY_ALIASES=libs-release-local=maven-releases,npm-remote=npmjs
```

Keys match exactly (case included) and may be up to 64 letters, digits, `.`, `_` and `-`, so keys with capitals that
are not valid Stashyard names can still be mapped; `api` is reserved. A node refuses to start, naming each conflict,
when a repository is named `api` (the API's endpoints are under `/artifactory/api/`), when an alias is also the name
of a repository or the `<remote>-cache` name of a remote, or when a repository `<x>-cache` exists next to a remote
`<x>` (Artifactory addresses a remote's cache as `<remote>-cache`). While the gate is on, creating a repository that
would cause such a conflict is refused: a repository named `api`, a repository named like an alias, a
`<remote>-cache` repository, or a remote whose `<remote>-cache` name is a repository or an alias. An alias whose
target does not exist (deleted since, for example) is not a conflict: a node logs a warning for it at startup and
starts, and the alias answers like a missing repository until the target is created again or the alias removed.

`artifactory.folderDelete.maxFiles` (`STASHYARD_ARTIFACTORY_FOLDER_DELETE_MAX_FILES`, default 10,000, at most
1,000,000) bounds a `DELETE` of a folder under `/artifactory/`: a folder holding more files (counting those the
caller cannot read) is left whole, and the answer is `409`.

`artifactory.listing.maxEntries` (`STASHYARD_ARTIFACTORY_LISTING_MAX_ENTRIES`, default 100,000, at most 1,000,000)
bounds the storage API (`/artifactory/api/storage/`): a listing (`?list`) or folder information with more entries
is refused with `400`, asking for a deeper path, before anything is written. Where the caller can read only some
paths of the repository, the bound counts every file read under the folder, also those the caller cannot read
([storage API](artifactory.md#storage-api)). `artifactory.listing.timeout` (`STASHYARD_ARTIFACTORY_LISTING_TIMEOUT`,
default 30s, from 100ms to 10m) bounds a whole listing or folder info, every statement of it together; each statement
also stops at 10 s. Past either the answer is `400` "query too expensive". A listing past the default cap reads its
files in statements of 100,001, so with a larger cap this bound, not the statement's, is the one it meets.

`artifactory.aql` bounds AQL (`/artifactory/api/search/aql`, [AQL](artifactory.md#aql)). `maxQueryLength`
(`STASHYARD_ARTIFACTORY_AQL_MAX_QUERY_LENGTH`, default 6,000 bytes, as Artifactory's default; 100 to 1,048,576) is
the longest query accepted. `maxResults` (`STASHYARD_ARTIFACTORY_AQL_MAX_RESULTS`, default 10,000, at most 100,000)
is the most results in one answer and the default `.limit`; a larger `.limit` is lowered to it, and a result it cuts
short carries Artifactory's `notification`. `timeout` (`STASHYARD_ARTIFACTORY_AQL_TIMEOUT`, default `10s`, 100 ms to
10 minutes) bounds the whole request, every statement of the read-only transaction it runs in together; past it
the answer is `400` "query too expensive".

`artifactory.rate` and `artifactory.search.rate` are token buckets per caller (an API key, a user, or the client
address for anonymous callers and failed credentials), on each node ([rate limits](artifactory.md#rate-limits)).
`perSecond` is the refill rate and `burst` the bucket's size, each 1 to 1,000,000. A search
(`/artifactory/api/search/*`) counts against `artifactory.search.rate` (default 50 a second, bursts of 100, enough
for a JFrog CLI spec of 100 patterns). `artifactory.rate`, which every request under `/artifactory/` counts against,
downloads included, is off by default (`perSecond` 0); set both its values to turn it on. Past either, the answer
is `429` with `Retry-After`. The limit across the cluster is the node count times these. Set
`server.trustProxyHeaders` behind a load balancer, or every anonymous caller shares the balancer's address.

## MCP endpoint

`mcp.enabled` (`STASHYARD_MCP_ENABLED`) turns on the [MCP endpoint](mcp.md) at `/mcp`, through which AI clients find
packages and images, their versions, metadata and vulnerability status with an API key and the caller's own
permissions. It is off by default; while it is off, `/mcp` answers the plain `404` that any unknown path does. It is
node configuration, not a run-time setting, because it changes routing: set it the same on every node and restart
them one at a time. The endpoint keeps no session state, so it needs no sticky sessions.

`mcp.apiKeys` (`STASHYARD_MCP_API_KEYS`) is `all` (the default: every principal's API keys, as on the REST API) or
`service`, which accepts only the keys of [service accounts](how-to/service-accounts.md); a person's key then gets `403`.
Passwords, portal sessions and the bootstrap token are never accepted at `/mcp` (`401`).

`mcp.rate` is a token bucket per caller (an API key, or the client address for failed credentials) on each node:
`perSecond` (`STASHYARD_MCP_RATE_PER_SECOND`, default 20) and `burst` (`STASHYARD_MCP_RATE_BURST`, default 40), each
1 to 1,000,000. Past it the answer is `429` with `Retry-After`. The limit across the cluster is the node count times
these. Before any key is looked up, each client address also has a bucket ten times as large, so one address cannot
make a key lookup per request past it with fresh or bad keys. Request bodies are capped at 4 MiB. A request with an
`Origin` header is served only if that origin is `server.publicURL`'s; with no `server.publicURL`, none is.

## Settings changed at run time

Three settings can also be changed while the server runs, by an admin with the API or with
[config as code](config-as-code.md), and the first two in the portal (**System** for the API key policy,
**Security** for the vulnerability policy):

| Setting | Configuration | API key |
|---|---|---|
| Global vulnerability policy | `vulnerabilities.policy` | `vulnerabilityPolicy` |
| API key policy (`maxLifetime`, `defaultLifetime`, `allowNonExpiring`; `ssoInactivityLimit` stays configuration-only) | `auth.tokens` | `tokenPolicy` |
| [Build retention](how-to/builds.md#build-retention) | none: no retention until one is saved | `buildRetention` |

```sh
curl -H "Authorization: Bearer $KEY" https://registry.example.org/api/v1/system/settings
curl -X PUT -H "Authorization: Bearer $KEY" https://registry.example.org/api/v1/system/settings/tokenPolicy \
  -d '{"maxLifetime":"90d","defaultLifetime":"30d","allowNonExpiring":false}'
curl -X DELETE -H "Authorization: Bearer $KEY" https://registry.example.org/api/v1/system/settings/tokenPolicy
```

The configuration gives each setting's default. A value saved this way is stored in PostgreSQL and overrides the
configuration on every node within moments; changing the configuration file or environment then has no effect
until the saved value is reset (`DELETE`, or **Reset to configuration** in the portal). The API and the portal show
where the effective value comes from (`config` or `database`), who saved it and when, and the configured value a
reset returns to. A node logs at startup which settings are overridden. Every change and reset is recorded in the
audit log (`settings.update`, `settings.reset`) with the value before and after. A saved value replaces the whole
setting: send every field. Saving the value already saved changes and records nothing. A setting in the
[config as code](config-as-code.md) `apply.file` is applied again on every start, replacing a value saved in the
portal since. Changing a setting does not change existing API keys or past gate decisions.

Every other setting is configuration-only, on purpose. They are infrastructure: the database, storage, listen
addresses, secrets, single sign-on and LDAP connections, and timeouts. Many are needed before the database can be
read, a wrong value could lock every admin out or take the server down with no way to fix it from the portal,
and they belong with the deployment (Helm values, Terraform, the container environment) where they are reviewed
and versioned with it. Changing one means restarting the nodes; do that one node at a time
([high availability](#high-availability)).

## High availability

Run any number of nodes with the same `database` and `storage` settings (S3 or Azure Blob, or a filesystem shared
by every node) behind any HTTP load balancer, without sticky sessions. Give each node a distinct `node.id`. The
load balancer should stream request and response bodies (no buffering) and fail over quickly to healthy nodes;
`deploy/compose/nginx.conf` is a working example. Use `/healthz` for liveness and `/readyz` for readiness: readiness
turns false while a node drains during shutdown.

Nodes connect only to a writable PostgreSQL server (`target_session_attrs=read-write` unless the URL sets
`target_session_attrs`) and follow a database failover on their own. [High availability](ha.md) describes how nodes
coordinate, the failure modes, database failover setups, scaling out and rolling upgrades.
