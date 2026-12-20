// SPDX-License-Identifier: Apache-2.0
// Shapes of the REST API (api/openapi.yaml) that the portal uses.

export type Kind = "local" | "remote" | "virtual";

export interface CleanupRule {
  name?: string;
  paths?: string[];
  action: "cleanup" | "keep";
  olderThan?: string;
  notDownloadedFor?: string;
  keepLatest?: number;
  maxSize?: string | number;
  prereleaseOnly?: boolean;
  allowDeleteLatest?: boolean;
}

export interface CleanupPolicy {
  enabled?: boolean;
  schedule?: { at?: string; every?: string };
  rules?: CleanupRule[];
  default?: CleanupRule;
  trash?: { enabled: boolean; retention?: string };
}

export interface VulnPolicy {
  mode?: string;
  severities?: string[] | null;
  fixedOnly?: boolean;
  licenses?: { allow?: string[]; deny?: string[] };
  minAge?: string;
}

/** Storage limits of a local repository (docs/how-to/storage-quotas.md); absent or 0 is no limit. */
export interface Quota {
  softBytes?: number;
  hardBytes?: number;
  softArtifacts?: number;
  hardArtifacts?: number;
}

/** Decides, for the paths its pattern matches, whether an upload may replace an existing artifact
 * (docs/how-to/overwrite-rules.md). */
export interface OverwriteRule {
  pattern: string;
  allow: boolean;
}

export interface Repository {
  name: string;
  format: string;
  kind: Kind;
  description?: string;
  anonymousRead: boolean;
  local?: {
    allowOverwrite: boolean;
    /** Tried in order before allowOverwrite; the first whose pattern matches decides. */
    overwriteRules?: OverwriteRule[];
    maxUploadSize?: number;
    versionPolicy?: string;
    distribution?: string;
    exportTargets?: ExportTarget[];
    quota?: Quota;
  };
  remote?: {
    url: string;
    username?: string;
    password?: string | null;
    passwordSet?: boolean;
    offline: boolean;
    metadataTTL?: string;
    timeout?: string;
    rateLimitWait?: string;
    include?: string[];
    exclude?: string[];
    distribution?: string;
    /** Hosts besides the upstream's that files may be fetched from (PyPI, npm, Go, Composer, pub). */
    fileHosts?: string[];
    /** Go only: verifier keys of the checksum databases named in fileHosts. */
    sumdbKeys?: string[];
    /** Docker only: get registry credentials from a cloud identity. Holds no secrets: those are the password. */
    cloudAuth?: CloudAuth;
  };
  virtual?: { members: string[]; defaultDeploy?: string };
  vulnerabilities?: VulnPolicy;
  cleanup?: CleanupPolicy;
  createdAt?: string;
  updatedAt?: string;
}

/** How a docker remote gets registry credentials from Amazon ECR or Azure Container Registry. */
export interface CloudAuth {
  type: "ecr" | "acr";
  region?: string;
  roleARN?: string;
  externalID?: string;
  tenantID?: string;
}

/** An Azure Blob container or S3 bucket that uploads to a generic local repository are copied to. */
export interface ExportTarget {
  name: string;
  type: "azure" | "s3";
  account?: string;
  container?: string;
  bucket?: string;
  region?: string;
  prefix?: string;
  endpoint?: string;
  deletes: boolean;
  credentials?: {
    /** Secrets are write-only: send to set, "" to clear, omit to keep. */
    accountKey?: string;
    accountKeySet?: boolean;
    sasToken?: string;
    sasTokenSet?: boolean;
    accessKeyID?: string;
    secretAccessKey?: string;
    secretAccessKeySet?: boolean;
    roleARN?: string;
    externalID?: string;
  };
}

export interface ExportStatus {
  pending: number;
  failed: number;
  lastError?: string;
  lastErrorAt?: string;
  failedExports: {
    id: number;
    target: string;
    path: string;
    op: "put" | "delete";
    attempts: number;
    lastError?: string;
    createdAt: string;
    updatedAt: string;
  }[];
}

export interface Artifact {
  path: string;
  digest: string;
  size: number;
  contentType: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  lastDownloadedAt?: string;
  downloadCount: number;
  purl?: string;
  licenses?: string[];
  publishedAt?: string;
  legalHold?: boolean;
  uploadedBy?: string;
  properties?: Record<string, string>;
}

export interface TreeEntry {
  name: string;
  folder: boolean;
  artifacts: number;
  size: number;
  updatedAt: string;
}

export interface SearchHit {
  repository: string;
  path: string;
  size: number;
  updatedAt: string;
  purl?: string;
}

export interface User {
  username: string;
  displayName: string;
  email: string;
  kind: string;
  source: string;
  admin: boolean;
  disabled: boolean;
  passwordSet: boolean;
  ownerGroup?: string;
  groups: string[];
  lastLoginAt?: string;
  createdAt: string;
  /** Set when an identity provider's SCIM client manages the user. */
  scim?: UserSCIM;
}

/** How SCIM manages a user (UserSCIM in api/openapi.yaml). */
export interface UserSCIM {
  provider: string;
  userName: string;
  externalId?: string;
  /** When SCIM set active=false. */
  disabledAt?: string;
  /** When SCIM deleted the user. */
  deletedAt?: string;
  /** When SCIM set active=false while an admin had the user disabled: enabling them applies it instead. */
  inactiveRequestedAt?: string;
}

export interface Me extends User {
  method: string;
  /** Your API keys that expire within 30 days. */
  expiringTokens?: Token[];
  /** Service accounts whose API keys you manage: owned by one of your groups, or every one for admins. */
  serviceAccounts?: string[];
}

export interface Group {
  name: string;
  description: string;
  externalNames: string[];
  members: string[];
  ssoMembers?: string[];
  tokenMaxLifetime?: string;
  tokenDefaultLifetime?: string;
}

export type Action = "read" | "annotate" | "deploy" | "delete" | "manage" | "scan-exception";
export const actions: Action[] = ["read", "annotate", "deploy", "delete", "manage", "scan-exception"];

export interface Grant {
  user?: string;
  group?: string;
  /** Every signed-in user (never anonymous callers). */
  everyone?: boolean;
  actions: Action[];
}

export interface PermissionTarget {
  name: string;
  repositories: string[];
  paths: string[];
  /** Build-name patterns the grants also apply to (ADR 0022). */
  builds?: string[];
  grants: Grant[];
}

export interface Token {
  id: number;
  owner: string;
  name: string;
  hint: string;
  repositories: string[];
  readOnly: boolean;
  origin: string;
  expiresAt?: string | null;
  createdAt: string;
  lastUsedAt?: string;
  lastUsedIP?: string;
  secret?: string;
}

/** A keyless CI trust rule (TrustRule in api/openapi.yaml). */
export interface TrustRule {
  name: string;
  issuer: string;
  audience: string;
  /** Claim names and the glob patterns their values must match; all must match. */
  claims: Record<string, string>;
  serviceAccount: string;
  repositories: string[];
  readOnly: boolean;
  /** A Go duration, such as "1h0m0s". */
  tokenLifetime: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  ip: string;
  success: boolean;
  details?: Record<string, unknown>;
}

/** A SCIM provisioning token, without its secret (SCIMToken in api/openapi.yaml). */
export interface SCIMToken {
  id: number;
  provider: string;
  name: string;
  hint: string;
  createdBy: string;
  createdAt: string;
  lastUsedAt?: string;
}

export interface Provider {
  name: string;
  type: string;
  displayName: string;
  loginURL: string;
}

export interface Feed {
  name: string;
  advisories: number;
  refreshedAt?: string;
  checkedAt?: string;
  error?: string;
}

export interface VulnStatus {
  generation: number;
  feeds: Feed[];
  policy: {
    mode: string;
    severities: string[];
    fixedOnly: boolean;
    allowLicenses?: string[];
    denyLicenses?: string[];
  };
  minAge?: string;
  severityLevels: string[];
}

export interface VulnEvent {
  id: number;
  at: string;
  repository: string;
  path: string;
  purl?: string;
  outcome: string;
  severity: string;
  advisories: string[];
  rules: string[];
  actor?: string;
}

export interface VulnException {
  id: number;
  repository: string;
  package?: string;
  versions?: string;
  digest?: string;
  advisories: string[];
  rules: string[];
  reason: string;
  approver: string;
  expiresAt: string;
  createdAt: string;
}

export interface ExceptionRequest {
  id: number;
  repository: string;
  package?: string;
  versions?: string;
  digest?: string;
  advisories: string[];
  rules: string[];
  reason: string;
  expiresAt: string;
  requestedBy: string;
  status: "pending" | "approved" | "rejected";
  decidedBy?: string;
  decidedAt?: string;
  note?: string;
  exceptionId?: number;
  canDecide: boolean;
  createdAt: string;
}

export interface Finding {
  id: string;
  aliases?: string[];
  summary?: string;
  severity: string;
  score?: number;
  fixed?: string[];
  counted?: boolean;
  exception?: number;
  /** A known malicious package (an OpenSSF MAL-* report): it counts whatever the policy. */
  malicious?: boolean;
  /** Who rated the severity: "osv", or a Trivy DB source such as "redhat" or "nvd". */
  severitySource?: string;
  /** The publishers of the merged advisories, with links, as their terms ask. */
  sources?: Attribution[];
}

export interface Attribution {
  source: string;
  name: string;
  url: string;
}

export interface Violation {
  rule: string;
  message: string;
  exception?: number;
}

export interface ReportRow {
  path: string;
  purl: string;
  digest: string;
  status: string;
  maxSeverity?: string;
  findings: Finding[] | null;
  violations: Violation[] | null;
  evaluatedAt?: string;
}

export interface Decision {
  repository: string;
  path?: string;
  package?: { purl: string; version: string };
  mode: string;
  findings: Finding[] | null;
  violations: Violation[] | null;
  failed: boolean;
  blocked: boolean;
}

export interface Candidate {
  path: string;
  size: number;
  uploadedAt: string;
  lastDownloadedAt?: string;
  rule: string;
  reason: string;
}

export interface CleanupPreview {
  repository: string;
  generatedAt: string;
  scanned: number;
  artifacts: number;
  bytes: number;
  keptForever: number;
  protected: Record<string, number>;
  rules: { rule: string; action: string; matched: number; artifacts: number; bytes: number }[];
  freedBytes: number;
  trash: boolean;
  trashRetention?: string;
  candidates: Candidate[];
  truncated: boolean;
}

export interface CleanupRun {
  id: number;
  trigger: string;
  actor: string;
  state: string;
  startedAt: string;
  finishedAt?: string;
  deleted: number;
  trashed: number;
  skipped: number;
  bytes: number;
  error?: string;
}

export interface TrashEntry {
  id: number;
  path: string;
  digest: string;
  size: number;
  uploadedAt: string;
  deletedAt: string;
  expiresAt: string;
  deletedBy: string;
  rule?: string;
}

export interface Node {
  id: string;
  version: string;
  commit: string;
  startedAt: string;
  lastSeen: string;
  healthy: boolean;
}

export interface StorageUsage {
  blobs: number;
  storedBytes: number;
  artifacts: number;
  logicalBytes: number;
  trashBytes: number;
  repositories: {
    repository: string;
    format: string;
    kind: Kind;
    artifacts: number;
    bytes: number;
    trashItems: number;
    trashBytes: number;
  }[];
}

export interface JobQueue {
  counts: { kind: string; state: string; count: number }[];
  jobs: {
    id: number;
    kind: string;
    state: string;
    attempts: number;
    maxAttempts: number;
    runAt: string;
    lockedBy?: string;
    lastError?: string;
    createdAt: string;
    finishedAt?: string;
  }[];
}

export interface SystemInfo {
  version: string;
  commit: string;
  node: string;
  schemaVersion: number;
  formats: string[];
}

/** A webhook (docs/how-to/webhooks.md). The secret is write-only: the API never returns it, except once on create. */
export interface Webhook {
  id: number;
  /** The repository it belongs to; absent for a global webhook. */
  repository?: string;
  url: string;
  events: string[];
  enabled: boolean;
  description: string;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  /** The newest entry of the delivery log, if there is one. */
  lastDelivery?: {
    id: number;
    state: WebhookDelivery["state"];
    responseStatus?: number;
    at: string;
  };
}

/** The answer to creating a webhook: with the generated secret, the only time it is returned. */
export interface CreatedWebhook extends Webhook {
  secret?: string;
}

export interface WebhookDelivery {
  id: number;
  deliveryId: string;
  event: string;
  resource: string;
  state: "pending" | "running" | "succeeded" | "failed";
  attempts: number;
  nextAttemptAt?: string;
  responseStatus?: number;
  durationMs?: number;
  lastError?: string;
  redeliveryOf?: number;
  deliveredAt?: string;
  createdAt: string;
  updatedAt: string;
}

/** A peer site replication links (GET /replication/peers). */
export interface ReplicationPeer {
  name: string;
  description: string;
  createdBy: string;
  createdAt: string;
  lastContactAt?: string;
  repositories: string[];
  /** Set for a peer that is the home of repositories replicated here. */
  url?: string;
  caCert?: string;
  certSha256?: string;
  hasKey: boolean;
  replicas: string[];
  hasLinkKey: boolean;
  linkKeyRotating: boolean;
  /** The link key, returned once when this site made it. */
  linkKey?: string;
}

/** A key a peer site uses to read this site's replication feed. */
export interface ReplicationKey {
  id: number;
  peer: string;
  name: string;
  hint: string;
  createdBy: string;
  createdAt: string;
  expiresAt?: string;
  lastUsedAt?: string;
  lastUsedIp?: string;
}

/** A repository this site replicates from its home at a peer site. */
export interface ReplicaStatus {
  repository: string;
  peer: string;
  homeRepository: string;
  state: "backfill" | "live" | "stalled" | "diverged" | "paused" | string;
  epoch?: number;
  cursor: number;
  head?: number;
  lagEvents: number;
  lagSeconds: number;
  lastContactAt?: string;
  lastAppliedAt?: string;
  lastError?: string;
  homeWarning?: string;
  siteWarning?: string;
  openDivergence: number;
  keptPaths: number;
  homeEpoch?: number;
  homeFencedSeq?: number;
  promotable: boolean;
  updatedAt: string;
}

/** A repository whose home is this site, as far as replication goes. */
export interface HomeStatus {
  repository: string;
  enabled: boolean;
  peers: string[];
  epoch: number;
  fencedAt?: string;
  /** The peer whose replica is to be promoted: the only one whose tells the home takes. */
  fencedFor?: string;
  supersededEpoch?: number;
  /** A promotion a peer told this site it is about to commit, not confirmed or cancelled yet. */
  pending?: { peer: string; epoch: number; since: string; cancellableAt: string };
  /** At a site promoted to be the home: until its old home confirms the promotion. */
  tell?: {
    peer: string;
    epoch: number;
    confirmed: boolean;
    refused?: boolean;
    attempts?: number;
    error?: string;
  };
  warning?: string;
}

/** A path where a replica and its home differ. */
export interface DivergenceEntry {
  id: number;
  repository: string;
  path: string;
  reason: string;
  homeSeq?: number;
  homeDigest?: string;
  localDigest?: string;
  details?: unknown;
  detectedAt: string;
  resolvedAt?: string;
  resolvedBy?: string;
  resolution?: string;
  kept: boolean;
  /** What the replica holds at the path now (GET of one entry only); null when it holds nothing. */
  currentDigest?: string | null;
}

export interface PromoteResult {
  repository: string;
  oldHome: string;
  cursor: number;
  epoch: number;
  forced: boolean;
  warnings: string[];
}

export interface DemoteResult {
  repository: string;
  newHome: string;
  unreplicated: number;
  warnings: string[];
}
