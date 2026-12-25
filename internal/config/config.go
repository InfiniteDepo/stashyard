// SPDX-License-Identifier: Apache-2.0

// Package config loads node configuration from defaults, an optional YAML file and environment variables, in that
// order of precedence (environment wins). Every string setting that has an environment variable also accepts
// <VAR>_FILE, naming a file to read the value from (for Kubernetes secrets and similar), and any string setting may
// be an Azure Key Vault reference, "keyvault:https://<vault>.vault.azure.net/secrets/<name>", read at startup.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/ldapauth"
	"github.com/infinitedepo/stashyard/internal/mail"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
	"github.com/infinitedepo/stashyard/internal/sso"
	"github.com/infinitedepo/stashyard/internal/storage/azure"
	"github.com/infinitedepo/stashyard/internal/storage/s3"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// EnvPrefix is the prefix of every environment variable Stashyard reads.
const EnvPrefix = "STASHYARD_"

// Config is the configuration of one Stashyard node.
type Config struct {
	Node     Node      `yaml:"node"`
	Server   Server    `yaml:"server"`
	Log      Log       `yaml:"log"`
	Metrics  Metrics   `yaml:"metrics"`
	Database db.Config `yaml:"database"`
	Storage  Storage   `yaml:"storage"`
	Auth     Auth      `yaml:"auth"`
	Secrets  Secrets   `yaml:"secrets"`
	// SMTP sends email: API key expiry reminders. Without a host, reminders are only shown in the portal.
	SMTP mail.Config `yaml:"smtp"`
	GC   GC          `yaml:"gc"`
	// Blob configures background work on stored blobs.
	Blob Blob `yaml:"blob"`
	// Cleanup configures scheduled cleanup and retention runs (docs/cleanup.md).
	Cleanup Cleanup `yaml:"cleanup"`
	Jobs    Jobs    `yaml:"jobs"`
	// Exports configures the workers that copy uploads to export targets (docs/how-to/export-targets.md).
	Exports Exports `yaml:"exports"`
	// Webhooks configures the workers that deliver webhooks (docs/how-to/webhooks.md).
	Webhooks Webhooks `yaml:"webhooks"`
	// Replication configures this site's replication feed for peer sites (docs/replication.md).
	Replication Replication `yaml:"replication"`
	Remote      Remote      `yaml:"remote"`
	Apply       Apply       `yaml:"apply"`
	// Vulnerabilities configures the vulnerability gate (docs/vulnerabilities.md).
	Vulnerabilities Vulnerabilities `yaml:"vulnerabilities"`
	// Artifactory configures the Artifactory-compatible API under /artifactory (docs/artifactory.md, ADR 0020).
	Artifactory Artifactory `yaml:"artifactory"`
	// MCP configures the Model Context Protocol endpoint /mcp for AI clients (docs/mcp.md, ADR 0021).
	MCP MCP `yaml:"mcp"`
	// Formats holds settings of single package formats.
	Formats Formats `yaml:"formats"`
	// Tracing turns on OpenTelemetry spans for requests and upstream calls. It is not read from the file: serve
	// sets it when the standard OTEL_* variables configure an OTLP endpoint (docs/observability.md).
	Tracing bool `yaml:"-"`
}

// Vulnerabilities configures the vulnerability gate.
type Vulnerabilities struct {
	// Policy is the global policy; repositories can override parts of it.
	Policy repo.VulnPolicy `yaml:"policy"`
	// ExceptionMaxLifetime caps how far ahead an exception may expire.
	ExceptionMaxLifetime iam.Duration `yaml:"exceptionMaxLifetime"`
	OSV                  OSV          `yaml:"osv"`
	// Trivy scans container images before their manifests are first served.
	Trivy Trivy `yaml:"trivy"`
	// TrivyDB imports Trivy's vulnerability database as a second advisory source, for the distributions OSV has no
	// feed for (docs/vulnerabilities.md#trivy-db).
	TrivyDB TrivyDB `yaml:"trivyDB"`
}

// TrivyDB configures the Trivy DB advisory feed. It is checked at every OSV refresh (vulnerabilities.osv.
// refreshInterval) and imported when it changed.
type TrivyDB struct {
	// Enabled imports the Trivy DB. Each install downloads it itself, from repository or url.
	Enabled bool `yaml:"enabled"`
	// Repository is the DB's OCI reference: Aqua Security's, or a mirror such as a Stashyard docker remote.
	Repository string `yaml:"repository"`
	// Username and Password authenticate to a mirror that needs them.
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// PlainHTTP reaches the repository's registry over http.
	PlainHTTP bool `yaml:"plainHTTP"`
	// URL, if set, reads the DB from a file instead: file:///path to a db.tar.gz, a trivy.db with its metadata.json
	// beside it, or a directory holding both (air-gapped installs).
	URL string `yaml:"url"`
	// Distributions are the distributions imported: redhat, amazon, sles, opensuse-leap, rocky, alma.
	Distributions []string `yaml:"distributions"`
	// TempDir holds the download and the extracted DB (about 1 GB) while they are imported; empty means $TMPDIR.
	TempDir string `yaml:"tempDir"`
}

// Trivy configures container image content scans with the Trivy command line.
type Trivy struct {
	// Path is the trivy executable. Empty disables image content scans.
	Path string `yaml:"path"`
	// Server is the URL of a Trivy server holding the database; empty scans standalone.
	Server string `yaml:"server"`
	// CacheDir holds the database and cache in standalone mode.
	CacheDir string `yaml:"cacheDir"`
	// Offline never downloads the database: import it into CacheDir (air-gapped installs).
	Offline bool `yaml:"offline"`
	// Timeout bounds one scan.
	Timeout time.Duration `yaml:"timeout"`
	// RescanAfter is how long a scan stands before a pull rescans the image in the background.
	RescanAfter time.Duration `yaml:"rescanAfter"`
	// Archives configures optional content scans of package archives (docs/vulnerabilities.md).
	Archives TrivyArchives `yaml:"archives"`
}

// TrivyArchives configures content scans of package archives (npm tarballs, jars, wheels, gems and others) with
// trivy rootfs on their safely extracted files.
type TrivyArchives struct {
	// Enabled scans package archives before they are first served. It needs Trivy (path).
	Enabled bool `yaml:"enabled"`
	// MaxSize caps the archive, in bytes. Larger archives are not scanned, which the policy counts as a violation.
	MaxSize int64 `yaml:"maxSize"`
	// MaxExtractedSize caps the extracted files in total, in bytes, against zip and gzip bombs.
	MaxExtractedSize int64 `yaml:"maxExtractedSize"`
	// MaxFiles caps the number of entries in an archive.
	MaxFiles int `yaml:"maxFiles"`
	// TempDir holds each archive being scanned and its extracted files; empty means the system's temporary
	// directory ($TMPDIR).
	TempDir string `yaml:"tempDir"`
}

// OSV configures the OSV advisory feeds.
type OSV struct {
	// URL is the export base (<url>/<ecosystem>/all.zip): the public OSV bucket, a mirror, or file:///dir for an
	// air-gapped directory. Empty disables refreshing; exports can still be imported with the API.
	URL string `yaml:"url"`
	// Feeds are the OSV ecosystems to import.
	Feeds []string `yaml:"feeds"`
	// RefreshInterval is how often feeds are checked for changes.
	RefreshInterval time.Duration `yaml:"refreshInterval"`
}

// Apply configures configuration as code applied at startup.
type Apply struct {
	// File is a declarative YAML file (repositories, groups, permission targets) applied at startup; see
	// docs/config-as-code.md. Empty means none.
	File string `yaml:"file"`
}

// Node identifies this process in the cluster.
type Node struct {
	// ID appears in job claims and logs. Defaults to hostname-pid.
	ID string `yaml:"id"`
}

// Server configures the HTTP listener.
type Server struct {
	// Listen is the address to listen on, e.g. ":8080" or "192.0.2.10:8080".
	Listen string `yaml:"listen"`
	// ShutdownTimeout bounds how long in-flight requests may take to finish after a shutdown signal.
	ShutdownTimeout time.Duration `yaml:"shutdownTimeout"`
	// ReadHeaderTimeout bounds how long a client may take to send request headers.
	ReadHeaderTimeout time.Duration `yaml:"readHeaderTimeout"`
	// IdleTimeout closes a kept-alive connection that sends no new request for this long.
	IdleTimeout time.Duration `yaml:"idleTimeout"`
	// StallTimeout and StallMinBytes bound a request's transfer without bounding its length: a client that, while
	// the server waits on it, moves fewer than StallMinBytes in StallTimeout is cut off. 0s turns it off.
	StallTimeout  time.Duration `yaml:"stallTimeout"`
	StallMinBytes int64         `yaml:"stallMinBytes"`
	// MaxConnections caps the connections open at once on this node; more wait to be accepted. 0 is no cap.
	MaxConnections int `yaml:"maxConnections"`
	// RequestRate limits each client address's requests on this node (429 past it); off by default.
	RequestRate RequestRate `yaml:"requestRate"`
	// MaxInFlight caps the requests handled at once on this node (503 past it); 0, the default, is no cap.
	MaxInFlight int `yaml:"maxInFlight"`
	// ClientIPv6PrefixBits is the IPv6 prefix the per-address limits (requestRate, auth.passwordChecks) count as one
	// client, since one client usually holds a whole /64. IPv4 addresses count one by one.
	ClientIPv6PrefixBits int `yaml:"clientIPv6PrefixBits"`
	// PublicURL is the externally visible base URL, e.g. "https://registry.example.org". Single sign-on needs it.
	PublicURL string `yaml:"publicURL"`
	// TrustProxyHeaders takes the client address from the last X-Forwarded-For entry. Enable only behind a load
	// balancer that appends it.
	TrustProxyHeaders bool `yaml:"trustProxyHeaders"`
	// ServerTiming sends a Server-Timing header with each response: how long its phases took (an upload's body,
	// fsync, the database transaction). Off by default: it tells any caller how long the server's work takes.
	ServerTiming bool `yaml:"serverTiming"`
}

// Log configures structured logging.
type Log struct {
	// Level is one of debug, info, warn, error.
	Level string `yaml:"level"`
	// Format is json (default) or text.
	Format string `yaml:"format"`
}

// Metrics configures the Prometheus endpoint, /metrics (docs/observability.md).
type Metrics struct {
	// Enabled serves /metrics. Default true.
	Enabled bool `yaml:"enabled"`
	// Listen serves /metrics on its own address (e.g. ":9090"), not on the main port.
	Listen string `yaml:"listen"`
	// Public lets anyone scrape /metrics on the main port. Otherwise it needs the token or an admin's
	// credentials there.
	Public bool `yaml:"public"`
	// Token, if set, must be sent as a bearer token to scrape /metrics (on either port).
	Token string `yaml:"token"`
}

// Storage selects and configures the blob store.
type Storage struct {
	// Type is filesystem, s3 or azure.
	Type       string       `yaml:"type"`
	Filesystem Filesystem   `yaml:"filesystem"`
	S3         s3.Config    `yaml:"s3"`
	Azure      azure.Config `yaml:"azure"`
	// Cache is an optional local disk cache of hot blobs in front of the object store, per node.
	Cache BlobCache `yaml:"cache"`
}

// BlobCache configures the per-node disk cache of blobs (docs/configuration.md). It is off unless Path is set.
type BlobCache struct {
	// Path is a local directory for the cache, never shared between nodes. Empty turns the cache off.
	Path string `yaml:"path"`
	// MaxSize caps the disk space the cache uses; least recently used blobs are evicted to stay under it.
	MaxSize repo.ByteSize `yaml:"maxSize"`
}

// Filesystem configures the filesystem driver.
type Filesystem struct {
	Path string `yaml:"path"`
}

// Auth configures authentication.
type Auth struct {
	// BootstrapToken is a break-glass admin credential for automation and recovery. Leave it empty in production
	// once an admin user exists.
	BootstrapToken string `yaml:"bootstrapToken"`
	// InitialAdmin creates a local admin user at startup if there is no enabled admin yet.
	InitialAdmin InitialAdmin `yaml:"initialAdmin"`
	// SessionTTL is how long a portal session lasts.
	SessionTTL time.Duration   `yaml:"sessionTTL"`
	Tokens     iam.TokenPolicy `yaml:"tokens"`
	// KeyUse audits changes in how API keys are used (requirements §7.2).
	KeyUse KeyUse           `yaml:"keyUse"`
	OIDC   []sso.OIDCConfig `yaml:"oidc"`
	SAML   []sso.SAMLConfig `yaml:"saml"`
	// GitHub signs users in with GitHub OAuth apps (github.com or GitHub Enterprise Server).
	GitHub []sso.GitHubConfig `yaml:"github"`
	// LDAP signs users in with their LDAP or Active Directory password (docs/configuration.md).
	LDAP ldapauth.Config `yaml:"ldap"`
	// SCIM configures SCIM 2.0 provisioning by identity providers (docs/how-to/scim.md).
	SCIM SCIM `yaml:"scim"`
	// PasswordChecks bounds the cost of password sign-ins (docs/configuration.md, denial-of-service protection).
	PasswordChecks PasswordChecks `yaml:"passwordChecks"`
}

// PasswordChecks bounds password sign-ins: each costs CPU (bcrypt) or a directory bind.
type PasswordChecks struct {
	// FailuresPerMinute and FailureBurst are each client address's budget of failed checks; past it, its checks
	// answer 429 until the budget refills. 0 FailuresPerMinute turns it off.
	FailuresPerMinute int `yaml:"failuresPerMinute"`
	FailureBurst      int `yaml:"failureBurst"`
	// MaxConcurrent caps the checks running at once on the node (0: the number of CPUs); more wait up to MaxWait,
	// then answer 503.
	MaxConcurrent int           `yaml:"maxConcurrent"`
	MaxWait       time.Duration `yaml:"maxWait"`
	// MaxPerAddress caps the checks running at once for each client address (default: the number of CPUs, at
	// most 8), so one address cannot hold every MaxConcurrent place; more wait up to MaxWait, then answer 429. 0 is
	// no cap. Keep it under the account lockout's 10 attempts: each check in flight counts as one until it succeeds.
	MaxPerAddress int `yaml:"maxPerAddress"`
	// CacheTTL remembers a successful check, as an HMAC of the credentials in memory only, so a client sending the
	// same password on every request (package managers with Basic authentication) pays for bcrypt or a directory
	// bind once per CacheTTL. A user disabled, locked or given a new password is refused at once; for LDAP users an
	// entry lasts at most a minute, as the directory cache's do. 0 turns it off. CacheSize bounds the entries kept.
	CacheTTL  time.Duration `yaml:"cacheTTL"`
	CacheSize int           `yaml:"cacheSize"`
}

// RequestRate is a token bucket per client address.
type RequestRate struct {
	// PerSecond is the refill rate; 0 turns the limit off.
	PerSecond int `yaml:"perSecond"`
	Burst     int `yaml:"burst"`
}

// SCIM configures SCIM 2.0 provisioning. SCIM tokens are made by admins (API, CLI or portal) and kept hashed in the
// database; Tokens adds tokens from the node configuration, which are never written to the database.
type SCIM struct {
	// RevokeDisabledAfter revokes, for good, the API keys SCIM disabled with their owner (active=false) once they
	// have been disabled this long. Until then, enabling the user enables them again.
	RevokeDisabledAfter iam.Duration `yaml:"revokeDisabledAfter"`
	Tokens              []SCIMToken  `yaml:"tokens"`
}

// SCIMToken is a SCIM bearer token from the node configuration, bound to one OIDC or SAML provider.
type SCIMToken struct {
	Provider string `yaml:"provider"`
	// Token is the secret, at least 32 characters (it may be a Key Vault reference); TokenFile reads it from a
	// file instead.
	Token     string `yaml:"token"`
	TokenFile string `yaml:"tokenFile"`
}

// KeyUse configures the audit of API key use patterns: a key used from a new network, or again after a long idle
// period, gets a token.use-pattern entry in the audit log.
type KeyUse struct {
	// NewNetwork audits uses from a network none of the key's last 16 networks was.
	NewNetwork bool `yaml:"newNetwork"`
	// IdleAfter audits the first use after a key was idle this long; 0 turns it off.
	IdleAfter iam.Duration `yaml:"idleAfter"`
	// IPv4Prefix and IPv6Prefix size the networks compared.
	IPv4Prefix int `yaml:"ipv4Prefix"`
	IPv6Prefix int `yaml:"ipv6Prefix"`
	// WriteInterval spaces the writes that record a key's use: one per key per interval on each node, plus one per
	// new network.
	WriteInterval time.Duration `yaml:"writeInterval"`
}

// InitialAdmin is the first admin account.
type InitialAdmin struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

// Secrets configures encryption of secrets stored in the database.
type Secrets struct {
	// Key is a base64-encoded 32-byte master key. Without it, upstream credentials cannot be stored. It seals every
	// new secret.
	Key string `yaml:"key"`
	// PreviousKeys are earlier master keys, base64-encoded 32 bytes each. They only open secrets sealed with them,
	// until "stashyard admin rewrap" moves those to Key (docs/how-to/rotate-master-key.md).
	PreviousKeys []string `yaml:"previousKeys"`
	// DerivationKey, if set, is the derivation root derived keys (apt and rpm signing keys, sign-in state,
	// short-lived tokens) come from instead of Key's, so they survive a rotation of Key: "stashyard admin
	// derivation-key" prints it from the previous key. A master key here is still accepted, with a warning.
	DerivationKey string `yaml:"derivationKey"`
	// AllowDerivationChange names the recorded derivation fingerprint (from the error of a node that refused to
	// start) that this node's derivation root may replace: the derived keys change, and the new fingerprint is
	// recorded, once. A node whose root differs from the then recorded one refuses to start again.
	AllowDerivationChange string `yaml:"allowDerivationChange"`
	// AllowMissingKeys starts the node even if stored secrets are sealed with keys it does not have (a lost key):
	// those secrets then fail when used. Without it, such a node refuses to start and names the keys.
	AllowMissingKeys bool `yaml:"allowMissingKeys"`
	// KeyVaultHostSuffix allows Key Vault references to vaults under one more domain than Azure's vault domains
	// (keyvault.HostSuffixes), e.g. a sovereign or private cloud's.
	KeyVaultHostSuffix string `yaml:"keyVaultHostSuffix"`
}

// Keys returns the master keys for secret.New.
func (s Secrets) Keys() secret.Keys {
	return secret.Keys{Current: s.Key, Previous: s.PreviousKeys, Derivation: s.DerivationKey}
}

// validate checks the keys' format; secret.New checks them again when the node starts.
func (s Secrets) validate() []error {
	var errs []error
	if s.Key == "" && (len(s.PreviousKeys) > 0 || s.DerivationKey != "") {
		errs = append(errs, errors.New("secrets.previousKeys and secrets.derivationKey need secrets.key (the current key)"))
	}
	check := func(name, k string) {
		if _, err := secret.KeyID(k); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	if s.Key != "" {
		check("secrets.key", s.Key)
	}
	for i, k := range s.PreviousKeys {
		check(fmt.Sprintf("secrets.previousKeys[%d]", i), k)
	}
	if s.DerivationKey != "" {
		check("secrets.derivationKey", s.DerivationKey)
	}
	return errs
}

// GC configures blob garbage collection.
type GC struct {
	Interval    time.Duration `yaml:"interval"`
	Grace       time.Duration `yaml:"grace"`
	UploadGrace time.Duration `yaml:"uploadGrace"`
}

// Artifactory configures the Artifactory-compatible API under /artifactory (ADR 0020). It is node configuration,
// not a run-time setting, because it changes routing: off, nothing under the prefix is routed.
type Artifactory struct {
	// Enabled routes /artifactory. It needs server.publicURL, which the API's absolute URLs are made from.
	Enabled bool `yaml:"enabled"`
	// Version is the Artifactory version api/system/version reports, which clients check features against.
	Version string `yaml:"version"`
	// Aliases maps an Artifactory repository key (matched exactly) to a Stashyard repository name, for keys that
	// are not valid Stashyard names or that a migration renamed. Checked at startup when Enabled.
	Aliases map[string]string `yaml:"aliases"`
	// FolderDelete bounds deleting a folder.
	FolderDelete ArtifactoryFolderDelete `yaml:"folderDelete"`
	// Listing bounds the storage API's listings.
	Listing ArtifactoryListing `yaml:"listing"`
	// AQL bounds api/search/aql.
	AQL ArtifactoryAQL `yaml:"aql"`
	// Rate limits each caller's requests under the prefix, per node; off (perSecond 0) by default.
	Rate ArtifactoryRate `yaml:"rate"`
	// Search limits each caller's requests to api/search/*, per node, on top of Rate.
	Search ArtifactorySearch `yaml:"search"`
}

// ArtifactoryRate is a token bucket per caller (API key, user, or client address for anonymous callers), on
// each node: a caller past it gets 429 with Retry-After.
type ArtifactoryRate struct {
	// PerSecond is the rate the bucket refills at, in requests a second.
	PerSecond int `yaml:"perSecond"`
	// Burst is the bucket's size: the most requests taken at once after a pause.
	Burst int `yaml:"burst"`
}

// ArtifactorySearch bounds api/search/*.
type ArtifactorySearch struct {
	Rate ArtifactoryRate `yaml:"rate"`
}

// ArtifactoryAQL bounds AQL queries (api/search/aql, ADR 0020 "Cost limits").
type ArtifactoryAQL struct {
	// MaxQueryLength is the longest query accepted, in bytes; a longer one answers 400.
	MaxQueryLength int `yaml:"maxQueryLength"`
	// MaxResults is the most results one answer holds, and the default .limit; more are trimmed, with a notification.
	MaxResults int `yaml:"maxResults"`
	// Timeout bounds each statement of a query; past it the answer is 400 ("query too expensive").
	Timeout time.Duration `yaml:"timeout"`
}

// ArtifactoryListing bounds the storage API's listings and folder information (api/storage).
type ArtifactoryListing struct {
	// MaxEntries is the most entries one answer holds; past it the answer is 400, asking for a deeper path.
	MaxEntries int `yaml:"maxEntries"`
	// Timeout bounds a whole listing or folder info, every statement of it together (each statement has its own
	// 10 s bound as well); past it the answer is 400 ("query too expensive").
	Timeout time.Duration `yaml:"timeout"`
}

// ArtifactoryFolderDelete bounds a DELETE of a folder under /artifactory.
type ArtifactoryFolderDelete struct {
	// MaxFiles is the most files one folder delete removes; a folder with more is refused whole (409).
	MaxFiles int `yaml:"maxFiles"`
}

func (r ArtifactoryRate) validate(name string, optional bool) []error {
	if optional && r.PerSecond == 0 {
		return nil // off; the burst is not used
	}
	var errs []error
	if r.PerSecond < 1 || r.PerSecond > 1000000 {
		errs = append(errs, fmt.Errorf("%s.perSecond must be between 1 and 1000000, not %d", name, r.PerSecond))
	}
	if r.Burst < 1 || r.Burst > 1000000 {
		errs = append(errs, fmt.Errorf("%s.burst must be between 1 and 1000000, not %d", name, r.Burst))
	}
	return errs
}

// MCP configures the Model Context Protocol endpoint /mcp (ADR 0021). It is node configuration, not a run-time
// setting, because it changes routing: off, /mcp is not routed.
type MCP struct {
	// Enabled routes POST /mcp.
	Enabled bool `yaml:"enabled"`
	// Rate limits each caller's MCP requests, per node.
	Rate MCPRate `yaml:"rate"`
	// APIKeys says whose API keys /mcp accepts: "all" (default) or "service" (service accounts only).
	APIKeys string `yaml:"apiKeys"`
}

// MCPRate is a token bucket per caller, as artifactory.rate is.
type MCPRate = ArtifactoryRate

// Values of mcp.apiKeys.
const (
	MCPKeysAll     = "all"
	MCPKeysService = "service"
)

func (m MCP) validate() []error {
	errs := m.Rate.validate("mcp.rate", false)
	if m.APIKeys != MCPKeysAll && m.APIKeys != MCPKeysService {
		errs = append(errs, fmt.Errorf("mcp.apiKeys must be %q or %q, not %q", MCPKeysAll, MCPKeysService, m.APIKeys))
	}
	return errs
}

// artifactoryKeyRE matches an Artifactory repository key usable as an alias.
var artifactoryKeyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// artifactoryVersionRE matches a version such as 7.90.0.
var artifactoryVersionRE = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)

func (a Artifactory) validate(publicURL string) []error {
	var errs []error
	if a.Enabled && publicURL == "" {
		errs = append(errs, errors.New("artifactory.enabled needs server.publicURL (STASHYARD_PUBLIC_URL): the API's URLs are absolute"))
	}
	if a.FolderDelete.MaxFiles < 1 || a.FolderDelete.MaxFiles > 1000000 {
		errs = append(errs, fmt.Errorf("artifactory.folderDelete.maxFiles must be between 1 and 1000000, not %d", a.FolderDelete.MaxFiles))
	}
	if a.Listing.MaxEntries < 1 || a.Listing.MaxEntries > 1000000 {
		errs = append(errs, fmt.Errorf("artifactory.listing.maxEntries must be between 1 and 1000000, not %d", a.Listing.MaxEntries))
	}
	if a.Listing.Timeout < 100*time.Millisecond || a.Listing.Timeout > 10*time.Minute {
		errs = append(errs, fmt.Errorf("artifactory.listing.timeout must be between 100ms and 10m, not %s", a.Listing.Timeout))
	}
	if a.AQL.MaxQueryLength < 100 || a.AQL.MaxQueryLength > 1<<20 {
		errs = append(errs, fmt.Errorf("artifactory.aql.maxQueryLength must be between 100 and 1048576, not %d", a.AQL.MaxQueryLength))
	}
	if a.AQL.MaxResults < 1 || a.AQL.MaxResults > 100000 {
		errs = append(errs, fmt.Errorf("artifactory.aql.maxResults must be between 1 and 100000, not %d", a.AQL.MaxResults))
	}
	errs = append(errs, a.Rate.validate("artifactory.rate", true)...)
	errs = append(errs, a.Search.Rate.validate("artifactory.search.rate", false)...)
	if a.AQL.Timeout < 100*time.Millisecond || a.AQL.Timeout > 10*time.Minute {
		errs = append(errs, fmt.Errorf("artifactory.aql.timeout must be between 100ms and 10m, not %s", a.AQL.Timeout))
	}
	if !artifactoryVersionRE.MatchString(a.Version) {
		errs = append(errs, fmt.Errorf("artifactory.version %q must be a version such as 7.90.0", a.Version))
	}
	for _, k := range slices.Sorted(maps.Keys(a.Aliases)) {
		switch target := a.Aliases[k]; {
		case !artifactoryKeyRE.MatchString(k):
			errs = append(errs, fmt.Errorf("artifactory.aliases: key %q must be 1-64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit", k))
		case strings.EqualFold(k, "api"):
			errs = append(errs, fmt.Errorf("artifactory.aliases: key %q is reserved for the API", k))
		case !repo.ValidName(target):
			errs = append(errs, fmt.Errorf("artifactory.aliases: %s maps to %q, which is not a valid repository name", k, target))
		case k == target:
			errs = append(errs, fmt.Errorf("artifactory.aliases: %s maps to itself", k))
		}
	}
	return errs
}

// Blob configures background work on stored blobs.
type Blob struct {
	Checksums BlobChecksums `yaml:"checksums"`
}

// BlobChecksums configures the job that computes the SHA-1 and MD5 of blobs stored before they were recorded at
// ingest (ADR 0020). It reads every such blob from the store once, at most BytesPerSecond, in runs of at most
// Budget, one run every Interval and sooner while blobs are left (docs/configuration.md).
type BlobChecksums struct {
	// Enabled schedules the job. Off, blobs stored before the upgrade have no SHA-1 or MD5 until uploaded again.
	Enabled bool `yaml:"enabled"`
	// BytesPerSecond caps the read rate from the store across the cluster (one run at a time).
	BytesPerSecond repo.ByteSize `yaml:"bytesPerSecond"`
	Interval       time.Duration `yaml:"interval"`
	Budget         time.Duration `yaml:"budget"`
}

// Cleanup configures repository cleanup. Policies themselves are part of each repository.
type Cleanup struct {
	// Enabled runs policies on their schedules. Turning it off pauses every scheduled run (manual runs, previews
	// and trash expiry continue), for example during maintenance.
	Enabled bool `yaml:"enabled"`
}

// Jobs configures the background job workers on this node.
type Jobs struct {
	Workers int `yaml:"workers"`
}

// Exports configures the export workers on this node.
type Exports struct {
	// Workers is the number of exports run at once on this node; 0 leaves exporting to the other nodes.
	Workers int `yaml:"workers"`
	// MaxAttempts is how often an export is tried before it is marked failed.
	MaxAttempts int `yaml:"maxAttempts"`
	// Backoff is the delay before the first retry, doubled for each later one up to MaxBackoff, with jitter.
	Backoff    time.Duration `yaml:"backoff"`
	MaxBackoff time.Duration `yaml:"maxBackoff"`
	// Lease is how long a node may go silent before another node takes over its running exports.
	Lease time.Duration `yaml:"lease"`
}

// Webhooks configures webhook delivery on this node.
type Webhooks struct {
	// Workers is the number of deliveries made at once on this node; 0 leaves delivering to the other nodes.
	Workers int `yaml:"workers"`
	// MaxAttempts is how often a delivery is tried before it is marked failed.
	MaxAttempts int `yaml:"maxAttempts"`
	// Backoff is the delay before the first retry, doubled for each later one up to MaxBackoff, with jitter.
	Backoff    time.Duration `yaml:"backoff"`
	MaxBackoff time.Duration `yaml:"maxBackoff"`
	// Timeout bounds one delivery attempt.
	Timeout time.Duration `yaml:"timeout"`
	// Lease is how long a node may go silent before another node takes over its running deliveries.
	Lease time.Duration `yaml:"lease"`
	// Retention is how long finished deliveries stay in the delivery log.
	Retention time.Duration `yaml:"retention"`
	// AllowedNetworks are CIDR networks global webhooks (administrators') may reach although they are blocked by
	// default: loopback, link-local (cloud metadata), private and other non-public addresses.
	AllowedNetworks []string `yaml:"allowedNetworks"`
	// RepositoryAllowedNetworks are the same for repository webhooks, which repository managers configure.
	RepositoryAllowedNetworks []string `yaml:"repositoryAllowedNetworks"`
	// AllowInsecureHTTP lets http:// webhook URLs reach any address webhooks may reach; without it, http:// is
	// only for the allowed networks.
	AllowInsecureHTTP bool `yaml:"allowInsecureHTTP"`
}

// Replication configures the replication feed of the repositories this site is the home of, and the puller of the
// repositories it replicates from peer sites (local.replica).
type Replication struct {
	// FeedRetention is how long a feed row stays when a peer it names has not read it. A peer that falls further
	// behind resyncs from a snapshot.
	FeedRetention time.Duration `yaml:"feedRetention"`
	// PullInterval is how often the puller asks each home for new events when it is caught up.
	PullInterval time.Duration `yaml:"pullInterval"`
	// MaxBackoff bounds the wait between failed pulls of a replica; after StallAfter failures in a row it shows as
	// stalled (and keeps retrying).
	MaxBackoff time.Duration `yaml:"maxBackoff"`
	StallAfter int           `yaml:"stallAfter"`
	// PeerTimeout bounds connecting to a peer site, waiting for its answer's headers, and a blob transfer that
	// delivers no bytes; a document request as a whole gets twice as long. A cut link shows on the replicas of the
	// peer within 4 x peerTimeout + pullInterval (docs/replication.md).
	PeerTimeout time.Duration `yaml:"peerTimeout"`
	// ReconcileInterval is how often each replica compares itself with its home's snapshot and repairs what differs;
	// 0 turns the reconcile off.
	ReconcileInterval time.Duration `yaml:"reconcileInterval"`
	// AutoResync starts a replica again from a snapshot when its home refuses its cursor (410: the feed restarted, the
	// cursor expired, the repository was replaced), with an alert and an audit entry. Without it the replica stops as
	// diverged until resynced by hand.
	AutoResync bool `yaml:"autoResync"`
	// TrashRetention is how long a replicated delete stays in the replica's trash.
	TrashRetention time.Duration `yaml:"trashRetention"`
	// Prefetch is how many blobs the puller downloads at once ahead of applying a page of events in order.
	Prefetch int `yaml:"prefetch"`
	// AllowInsecureHTTP lets a peer's url be http:// (for tests); replication keys then cross the network in clear.
	AllowInsecureHTTP bool `yaml:"allowInsecureHTTP"`
	// ClientCertFile and ClientKeyFile, if set, are the certificate and key (PEM) this site presents to homes that
	// require mutual TLS.
	ClientCertFile string `yaml:"clientCertFile"`
	ClientKeyFile  string `yaml:"clientKeyFile"`
}

// Networks parses AllowedNetworks.
func (w Webhooks) Networks() ([]netip.Prefix, error) {
	return parseNetworks("webhooks.allowedNetworks", w.AllowedNetworks)
}

// RepositoryNetworks parses RepositoryAllowedNetworks.
func (w Webhooks) RepositoryNetworks() ([]netip.Prefix, error) {
	return parseNetworks("webhooks.repositoryAllowedNetworks", w.RepositoryAllowedNetworks)
}

// parseNetworks parses CIDR networks; IPv4-mapped IPv6 networks (::ffff:a.b.c.d/n) become IPv4 ones, as the
// addresses they are matched against are unmapped.
func parseNetworks(key string, nets []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(nets))
	for _, s := range nets {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a CIDR network", key, s)
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("%s: %q is wider than the IPv4-mapped range", key, s)
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Remote configures upstream downloads.
type Remote struct {
	Timeout      time.Duration `yaml:"timeout"`
	StallTimeout time.Duration `yaml:"stallTimeout"`
	// StallMinBytes is what an upstream body must deliver in StallTimeout of waiting for it, or the download is
	// aborted and resumed.
	StallMinBytes int64 `yaml:"stallMinBytes"`
	Attempts      int   `yaml:"attempts"`
	// RateLimitWait is how long a fetch keeps retrying an upstream that rate limits it (429 or 503) before the
	// client gets a 503 with Retry-After; a remote's rateLimitWait overrides it.
	RateLimitWait time.Duration `yaml:"rateLimitWait"`
	// MaxLFSObjectSize caps one Git LFS object fetched from an upstream, in bytes (the batch API's sizes come from
	// the upstream, so they are not trusted as a bound).
	MaxLFSObjectSize int64 `yaml:"maxLFSObjectSize"`
}

// Formats holds settings of single package formats.
type Formats struct {
	CocoaPods CocoaPodsFormat `yaml:"cocoapods"`
}

// CocoaPodsFormat configures CocoaPods repositories.
type CocoaPodsFormat struct {
	// MaxUnpackedSize caps what an uploaded .tar.gz pod decompresses to while its podspec is looked for, in bytes:
	// a pod past it is refused with 413.
	MaxUnpackedSize int64 `yaml:"maxUnpackedSize"`
}

// Default returns the built-in defaults. The default OSV feeds are the ecosystems the package formats register at
// init time (vuln.DefaultFeeds), so the binary must import internal/formats/all (the app does) before calling it;
// without the formats, only the built-in Hex feed is on.
func Default() Config {
	return Config{
		Server: Server{
			Listen:               ":8080",
			ShutdownTimeout:      30 * time.Second,
			ReadHeaderTimeout:    10 * time.Second,
			IdleTimeout:          120 * time.Second,
			StallTimeout:         60 * time.Second,
			StallMinBytes:        1 << 10,
			MaxConnections:       10000,
			ClientIPv6PrefixBits: 64,
		},
		Log:      Log{Level: "info", Format: "json"},
		Metrics:  Metrics{Enabled: true},
		Database: db.Config{AutoMigrate: true, MaxConns: 32, TCPUserTimeout: db.DefaultTCPUserTimeout},
		Storage:  Storage{Type: "filesystem", Filesystem: Filesystem{Path: "./data"}},
		GC:       GC{Interval: time.Hour, Grace: 24 * time.Hour, UploadGrace: 24 * time.Hour},
		Cleanup:  Cleanup{Enabled: true},
		Artifactory: Artifactory{Version: "7.90.0", FolderDelete: ArtifactoryFolderDelete{MaxFiles: 10000}, Listing: ArtifactoryListing{MaxEntries: 100000, Timeout: 30 * time.Second}, AQL: ArtifactoryAQL{MaxQueryLength: 6000, MaxResults: 10000, Timeout: 10 * time.Second},
			Search: ArtifactorySearch{Rate: ArtifactoryRate{PerSecond: 50, Burst: 100}}},
		MCP: MCP{Rate: MCPRate{PerSecond: 20, Burst: 40}, APIKeys: MCPKeysAll},
		Blob: Blob{Checksums: BlobChecksums{Enabled: true, BytesPerSecond: 32 << 20, Interval: 6 * time.Hour,
			Budget: 10 * time.Minute}},
		Auth: Auth{
			InitialAdmin: InitialAdmin{Username: "admin"},
			SessionTTL:   12 * time.Hour,
			Tokens: iam.TokenPolicy{MaxLifetime: 365 * 24 * time.Hour, DefaultLifetime: 90 * 24 * time.Hour,
				SSOInactivityLimit: 90 * 24 * time.Hour},
			KeyUse: KeyUse{NewNetwork: true, IdleAfter: iam.Duration(30 * 24 * time.Hour), IPv4Prefix: 24, IPv6Prefix: 64,
				WriteInterval: time.Minute},
			SCIM: SCIM{RevokeDisabledAfter: iam.Duration(30 * 24 * time.Hour)},
			PasswordChecks: PasswordChecks{FailuresPerMinute: 30, FailureBurst: 10, MaxWait: 5 * time.Second,
				MaxPerAddress: min(runtime.NumCPU(), 8), CacheTTL: 5 * time.Minute, CacheSize: 50000},
		},
		Jobs: Jobs{Workers: 4},
		Exports: Exports{Workers: 2, MaxAttempts: 10, Backoff: 5 * time.Second, MaxBackoff: time.Hour,
			Lease: time.Minute},
		Webhooks: Webhooks{Workers: 2, MaxAttempts: 10, Backoff: 10 * time.Second, MaxBackoff: time.Hour,
			Timeout: 10 * time.Second, Lease: time.Minute, Retention: 30 * 24 * time.Hour},
		Replication: Replication{FeedRetention: 7 * 24 * time.Hour, PullInterval: 2 * time.Second,
			MaxBackoff: 5 * time.Minute, StallAfter: 6, PeerTimeout: 30 * time.Second, ReconcileInterval: 6 * time.Hour, AutoResync: true,
			TrashRetention: 30 * 24 * time.Hour, Prefetch: 4},
		Remote: Remote{Timeout: 30 * time.Second, StallTimeout: 30 * time.Second, StallMinBytes: 1 << 10, Attempts: 4, RateLimitWait: 2 * time.Minute,
			MaxLFSObjectSize: 100 << 30},
		Formats: Formats{CocoaPods: CocoaPodsFormat{MaxUnpackedSize: 4 << 30}},
		Vulnerabilities: Vulnerabilities{
			Policy:               vuln.DefaultPolicy(),
			ExceptionMaxLifetime: iam.Duration(365 * 24 * time.Hour),
			OSV:                  OSV{URL: vuln.DefaultOSVURL, Feeds: vuln.DefaultFeeds(), RefreshInterval: time.Hour},
			TrivyDB:              TrivyDB{Repository: vuln.DefaultTrivyDBRepository, Distributions: vuln.DefaultTrivyDistributions()},
			Trivy: Trivy{Timeout: 10 * time.Minute, RescanAfter: vuln.DefaultScanTTL, Archives: TrivyArchives{
				MaxSize: vuln.DefaultArchiveLimits.MaxSize, MaxExtractedSize: vuln.DefaultArchiveLimits.MaxExtractedSize,
				MaxFiles: vuln.DefaultArchiveLimits.MaxFiles,
			}},
		},
	}
}

// LookupEnv matches os.LookupEnv; tests pass their own.
type LookupEnv func(key string) (string, bool)

// Load builds the configuration. path may be empty, in which case no file is read. lookup may be nil, in which case
// os.LookupEnv is used. String settings written as Azure Key Vault references are read from Key Vault.
func Load(path string, lookup LookupEnv) (Config, error) {
	return LoadWith(path, lookup, nil)
}

// LoadWith is Load with a resolver for secret references; nil reads them from Azure Key Vault with the node's
// Azure identity.
func LoadWith(path string, lookup LookupEnv, resolve SecretResolver) (Config, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	cfg := Default()

	if path != "" {
		data, err := os.ReadFile(path) //nolint:gosec // G304: the operator chooses the config path.
		if err != nil {
			return Config{}, fmt.Errorf("read config file: %w", err)
		}
		if err := decodeYAML(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config file %s: %w", path, err)
		}
	}

	if err := applyEnv(&cfg, lookup); err != nil {
		return Config{}, err
	}
	for i := range cfg.Auth.OIDC {
		o := &cfg.Auth.OIDC[i]
		if o.ClientSecretFile != "" {
			if o.ClientSecret != "" {
				return Config{}, fmt.Errorf("auth.oidc %s: set clientSecret or clientSecretFile, not both", o.Name)
			}
			b, err := os.ReadFile(o.ClientSecretFile)
			if err != nil {
				return Config{}, fmt.Errorf("auth.oidc %s: %w", o.Name, err)
			}
			o.ClientSecret = strings.TrimRight(string(b), "\r\n")
		}
	}
	for i := range cfg.Auth.SCIM.Tokens {
		t := &cfg.Auth.SCIM.Tokens[i]
		if t.TokenFile != "" {
			if t.Token != "" {
				return Config{}, fmt.Errorf("auth.scim.tokens[%d]: set token or tokenFile, not both", i)
			}
			b, err := os.ReadFile(t.TokenFile)
			if err != nil {
				return Config{}, fmt.Errorf("auth.scim.tokens[%d]: %w", i, err)
			}
			t.Token = strings.TrimRight(string(b), "\r\n")
		}
	}
	for i := range cfg.Auth.GitHub {
		g := &cfg.Auth.GitHub[i]
		if g.ClientSecretFile != "" {
			if g.ClientSecret != "" {
				return Config{}, fmt.Errorf("auth.github %s: set clientSecret or clientSecretFile, not both", g.Name)
			}
			b, err := os.ReadFile(g.ClientSecretFile)
			if err != nil {
				return Config{}, fmt.Errorf("auth.github %s: %w", g.Name, err)
			}
			g.ClientSecret = strings.TrimRight(string(b), "\r\n")
		}
	}
	if err := resolveSecrets(&cfg, resolve); err != nil {
		return Config{}, err
	}
	if cfg.Node.ID == "" {
		host, _ := os.Hostname()
		cfg.Node.ID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decodeYAML decodes strictly: unknown keys are errors so typos do not pass silently.
func decodeYAML(data []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func applyEnv(cfg *Config, lookup LookupEnv) error {
	strs := map[string]*string{
		"REPLICATION_CLIENT_CERT_FILE":    &cfg.Replication.ClientCertFile,
		"REPLICATION_CLIENT_KEY_FILE":     &cfg.Replication.ClientKeyFile,
		"NODE_ID":                         &cfg.Node.ID,
		"LISTEN":                          &cfg.Server.Listen,
		"LOG_LEVEL":                       &cfg.Log.Level,
		"LOG_FORMAT":                      &cfg.Log.Format,
		"DATABASE_URL":                    &cfg.Database.URL,
		"STORAGE_TYPE":                    &cfg.Storage.Type,
		"STORAGE_PATH":                    &cfg.Storage.Filesystem.Path,
		"S3_BUCKET":                       &cfg.Storage.S3.Bucket,
		"S3_PREFIX":                       &cfg.Storage.S3.Prefix,
		"S3_REGION":                       &cfg.Storage.S3.Region,
		"S3_ENDPOINT":                     &cfg.Storage.S3.Endpoint,
		"S3_ACCESS_KEY_ID":                &cfg.Storage.S3.AccessKeyID,
		"S3_SECRET_ACCESS_KEY":            &cfg.Storage.S3.SecretAccessKey,
		"AZURE_CONNECTION_STRING":         &cfg.Storage.Azure.ConnectionString,
		"AZURE_ACCOUNT_URL":               &cfg.Storage.Azure.AccountURL,
		"AZURE_CONTAINER":                 &cfg.Storage.Azure.Container,
		"AZURE_PREFIX":                    &cfg.Storage.Azure.Prefix,
		"BLOB_CACHE_PATH":                 &cfg.Storage.Cache.Path,
		"BOOTSTRAP_TOKEN":                 &cfg.Auth.BootstrapToken,
		"ADMIN_USERNAME":                  &cfg.Auth.InitialAdmin.Username,
		"ADMIN_PASSWORD":                  &cfg.Auth.InitialAdmin.Password,
		"PUBLIC_URL":                      &cfg.Server.PublicURL,
		"APPLY_FILE":                      &cfg.Apply.File,
		"ARTIFACTORY_VERSION":             &cfg.Artifactory.Version,
		"MCP_API_KEYS":                    &cfg.MCP.APIKeys,
		"OSV_URL":                         &cfg.Vulnerabilities.OSV.URL,
		"TRIVY_PATH":                      &cfg.Vulnerabilities.Trivy.Path,
		"TRIVY_SERVER":                    &cfg.Vulnerabilities.Trivy.Server,
		"TRIVY_CACHE_DIR":                 &cfg.Vulnerabilities.Trivy.CacheDir,
		"TRIVY_DB_REPOSITORY":             &cfg.Vulnerabilities.TrivyDB.Repository,
		"TRIVY_DB_USERNAME":               &cfg.Vulnerabilities.TrivyDB.Username,
		"TRIVY_DB_PASSWORD":               &cfg.Vulnerabilities.TrivyDB.Password,
		"TRIVY_DB_URL":                    &cfg.Vulnerabilities.TrivyDB.URL,
		"TRIVY_DB_TEMP_DIR":               &cfg.Vulnerabilities.TrivyDB.TempDir,
		"VULN_MODE":                       &cfg.Vulnerabilities.Policy.Mode,
		"SECRETS_KEY":                     &cfg.Secrets.Key,
		"SECRETS_DERIVATION_KEY":          &cfg.Secrets.DerivationKey,
		"SECRETS_ALLOW_DERIVATION_CHANGE": &cfg.Secrets.AllowDerivationChange,
		"KEYVAULT_HOST_SUFFIX":            &cfg.Secrets.KeyVaultHostSuffix,
		"METRICS_TOKEN":                   &cfg.Metrics.Token,
		"METRICS_ADDR":                    &cfg.Metrics.Listen,
		"LDAP_URL":                        &cfg.Auth.LDAP.URL,
		"LDAP_CA_FILE":                    &cfg.Auth.LDAP.CAFile,
		"LDAP_BIND_DN":                    &cfg.Auth.LDAP.BindDN,
		"LDAP_BIND_PASSWORD":              &cfg.Auth.LDAP.BindPassword,
		"LDAP_USER_BASE_DN":               &cfg.Auth.LDAP.UserBaseDN,
		"LDAP_USER_FILTER":                &cfg.Auth.LDAP.UserFilter,
		"LDAP_GROUP_BASE_DN":              &cfg.Auth.LDAP.GroupBaseDN,
		"LDAP_GROUP_FILTER":               &cfg.Auth.LDAP.GroupFilter,
		"SMTP_HOST":                       &cfg.SMTP.Host,
		"SMTP_TLS":                        &cfg.SMTP.TLS,
		"SMTP_USERNAME":                   &cfg.SMTP.Username,
		"SMTP_PASSWORD":                   &cfg.SMTP.Password,
		"SMTP_FROM":                       &cfg.SMTP.From,
		"TRIVY_ARCHIVE_TEMP_DIR":          &cfg.Vulnerabilities.Trivy.Archives.TempDir,
	}
	for key, dst := range strs {
		v, ok, err := lookupWithFile(lookup, EnvPrefix+key)
		if err != nil {
			return err
		}
		if ok {
			*dst = v
		}
	}

	bools := map[string]*bool{
		"DATABASE_AUTO_MIGRATE":           &cfg.Database.AutoMigrate,
		"S3_USE_PATH_STYLE":               &cfg.Storage.S3.UsePathStyle,
		"TRIVY_OFFLINE":                   &cfg.Vulnerabilities.Trivy.Offline,
		"TRIVY_SCAN_ARCHIVES":             &cfg.Vulnerabilities.Trivy.Archives.Enabled,
		"TRIVY_DB_ENABLED":                &cfg.Vulnerabilities.TrivyDB.Enabled,
		"TRIVY_DB_PLAIN_HTTP":             &cfg.Vulnerabilities.TrivyDB.PlainHTTP,
		"AZURE_CREATE_CONTAINER":          &cfg.Storage.Azure.CreateContainer,
		"TRUST_PROXY_HEADERS":             &cfg.Server.TrustProxyHeaders,
		"SERVER_TIMING":                   &cfg.Server.ServerTiming,
		"TOKEN_ALLOW_NON_EXPIRING":        &cfg.Auth.Tokens.AllowNonExpiring,
		"KEY_USE_NEW_NETWORK":             &cfg.Auth.KeyUse.NewNetwork,
		"CLEANUP_ENABLED":                 &cfg.Cleanup.Enabled,
		"WEBHOOK_ALLOW_INSECURE_HTTP":     &cfg.Webhooks.AllowInsecureHTTP,
		"REPLICATION_AUTO_RESYNC":         &cfg.Replication.AutoResync,
		"REPLICATION_ALLOW_INSECURE_HTTP": &cfg.Replication.AllowInsecureHTTP,
		"SECRETS_ALLOW_MISSING_KEYS":      &cfg.Secrets.AllowMissingKeys,
		"METRICS_ENABLED":                 &cfg.Metrics.Enabled,
		"METRICS_PUBLIC":                  &cfg.Metrics.Public,
		"LDAP_START_TLS":                  &cfg.Auth.LDAP.StartTLS,
		"LDAP_ALLOW_INSECURE":             &cfg.Auth.LDAP.AllowInsecure,
		"DATABASE_ENTRA_AUTH":             &cfg.Database.EntraAuth,
		"BLOB_CHECKSUMS_ENABLED":          &cfg.Blob.Checksums.Enabled,
		"ARTIFACTORY_ENABLED":             &cfg.Artifactory.Enabled,
		"MCP_ENABLED":                     &cfg.MCP.Enabled,
	}
	for key, dst := range bools {
		if v, ok := lookup(EnvPrefix + key); ok {
			switch strings.ToLower(v) {
			case "1", "true", "yes", "on":
				*dst = true
			case "0", "false", "no", "off", "":
				*dst = false
			default:
				return fmt.Errorf("%s%s: %q is not a boolean", EnvPrefix, key, v)
			}
		}
	}

	ints := map[string]*int{
		"ARTIFACTORY_FOLDER_DELETE_MAX_FILES": &cfg.Artifactory.FolderDelete.MaxFiles,
		"ARTIFACTORY_LISTING_MAX_ENTRIES":     &cfg.Artifactory.Listing.MaxEntries,
		"ARTIFACTORY_AQL_MAX_QUERY_LENGTH":    &cfg.Artifactory.AQL.MaxQueryLength,
		"ARTIFACTORY_AQL_MAX_RESULTS":         &cfg.Artifactory.AQL.MaxResults,
		"ARTIFACTORY_RATE_PER_SECOND":         &cfg.Artifactory.Rate.PerSecond,
		"ARTIFACTORY_RATE_BURST":              &cfg.Artifactory.Rate.Burst,
		"ARTIFACTORY_SEARCH_RATE_PER_SECOND":  &cfg.Artifactory.Search.Rate.PerSecond,
		"ARTIFACTORY_SEARCH_RATE_BURST":       &cfg.Artifactory.Search.Rate.Burst,
		"MCP_RATE_PER_SECOND":                 &cfg.MCP.Rate.PerSecond,
		"MCP_RATE_BURST":                      &cfg.MCP.Rate.Burst,
		"JOBS_WORKERS":                        &cfg.Jobs.Workers,
		"MAX_CONNECTIONS":                     &cfg.Server.MaxConnections,
		"MAX_IN_FLIGHT":                       &cfg.Server.MaxInFlight,
		"REQUEST_RATE_PER_SECOND":             &cfg.Server.RequestRate.PerSecond,
		"REQUEST_RATE_BURST":                  &cfg.Server.RequestRate.Burst,
		"AUTH_PASSWORD_FAILURES_PER_MINUTE":   &cfg.Auth.PasswordChecks.FailuresPerMinute,
		"AUTH_PASSWORD_FAILURE_BURST":         &cfg.Auth.PasswordChecks.FailureBurst,
		"AUTH_PASSWORD_MAX_CONCURRENT":        &cfg.Auth.PasswordChecks.MaxConcurrent,
		"AUTH_PASSWORD_MAX_PER_ADDRESS":       &cfg.Auth.PasswordChecks.MaxPerAddress,
		"AUTH_PASSWORD_CACHE_SIZE":            &cfg.Auth.PasswordChecks.CacheSize,
		"CLIENT_IPV6_PREFIX_BITS":             &cfg.Server.ClientIPv6PrefixBits,
		"EXPORT_WORKERS":                      &cfg.Exports.Workers,
		"EXPORT_MAX_ATTEMPTS":                 &cfg.Exports.MaxAttempts,
		"WEBHOOK_WORKERS":                     &cfg.Webhooks.Workers,
		"WEBHOOK_MAX_ATTEMPTS":                &cfg.Webhooks.MaxAttempts,
		"REMOTE_ATTEMPTS":                     &cfg.Remote.Attempts,
		"SMTP_PORT":                           &cfg.SMTP.Port,
		"TRIVY_ARCHIVE_MAX_FILES":             &cfg.Vulnerabilities.Trivy.Archives.MaxFiles,
		"REPLICATION_STALL_AFTER":             &cfg.Replication.StallAfter,
		"REPLICATION_PREFETCH":                &cfg.Replication.Prefetch,
	}
	for key, dst := range ints {
		if v, ok := lookup(EnvPrefix + key); ok {
			if _, err := fmt.Sscanf(v, "%d", dst); err != nil {
				return fmt.Errorf("%s%s: %q is not an integer", EnvPrefix, key, v)
			}
		}
	}
	sizes := map[string]*int64{
		"REMOTE_MAX_LFS_OBJECT_SIZE":          &cfg.Remote.MaxLFSObjectSize,
		"FORMATS_COCOAPODS_MAX_UNPACKED_SIZE": &cfg.Formats.CocoaPods.MaxUnpackedSize,
		"TRIVY_ARCHIVE_MAX_SIZE":              &cfg.Vulnerabilities.Trivy.Archives.MaxSize,
		"STALL_MIN_BYTES":                     &cfg.Server.StallMinBytes,
		"REMOTE_STALL_MIN_BYTES":              &cfg.Remote.StallMinBytes,
		"TRIVY_ARCHIVE_MAX_EXTRACTED_SIZE":    &cfg.Vulnerabilities.Trivy.Archives.MaxExtractedSize,
	}
	for key, dst := range sizes {
		if v, ok := lookup(EnvPrefix + key); ok {
			n, err := repo.ParseByteSize(v)
			if err != nil {
				return fmt.Errorf("%s%s: %w", EnvPrefix, key, err)
			}
			*dst = int64(n)
		}
	}
	if v, ok := lookup(EnvPrefix + "DATABASE_MAX_CONNS"); ok {
		if _, err := fmt.Sscanf(v, "%d", &cfg.Database.MaxConns); err != nil {
			return fmt.Errorf("%sDATABASE_MAX_CONNS: %q is not an integer", EnvPrefix, v)
		}
	}

	lists := map[string]*[]string{
		"OSV_FEEDS":                           &cfg.Vulnerabilities.OSV.Feeds,
		"TRIVY_DB_DISTRIBUTIONS":              &cfg.Vulnerabilities.TrivyDB.Distributions,
		"VULN_SEVERITIES":                     &cfg.Vulnerabilities.Policy.Severities,
		"WEBHOOK_ALLOWED_NETWORKS":            &cfg.Webhooks.AllowedNetworks,
		"WEBHOOK_REPOSITORY_ALLOWED_NETWORKS": &cfg.Webhooks.RepositoryAllowedNetworks,
	}
	for key, dst := range lists {
		if v, ok := lookup(EnvPrefix + key); ok {
			*dst = []string{}
			for item := range strings.SplitSeq(v, ",") {
				if item = strings.TrimSpace(item); item != "" {
					*dst = append(*dst, item)
				}
			}
		}
	}
	// Previous keys are separated by commas or white space (base64 has neither), so a _FILE may list one per line.
	if v, ok, err := lookupWithFile(lookup, EnvPrefix+"SECRETS_PREVIOUS_KEYS"); err != nil {
		return err
	} else if ok {
		cfg.Secrets.PreviousKeys = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	}
	if v, ok := lookup(EnvPrefix + "BLOB_CACHE_MAX_SIZE"); ok {
		n, err := repo.ParseByteSize(v)
		if err != nil {
			return fmt.Errorf("%sBLOB_CACHE_MAX_SIZE: %w", EnvPrefix, err)
		}
		cfg.Storage.Cache.MaxSize = n
	}
	// Aliases as key=name pairs separated by commas: "libs-release=maven-releases,Generic-Local=files".
	if v, ok := lookup(EnvPrefix + "ARTIFACTORY_ALIASES"); ok {
		cfg.Artifactory.Aliases = map[string]string{}
		for pair := range strings.SplitSeq(v, ",") {
			if pair = strings.TrimSpace(pair); pair == "" {
				continue
			}
			k, name, ok := strings.Cut(pair, "=")
			if !ok {
				return fmt.Errorf("%sARTIFACTORY_ALIASES: %q is not key=name", EnvPrefix, pair)
			}
			cfg.Artifactory.Aliases[strings.TrimSpace(k)] = strings.TrimSpace(name)
		}
	}
	if v, ok := lookup(EnvPrefix + "BLOB_CHECKSUMS_BYTES_PER_SECOND"); ok {
		n, err := repo.ParseByteSize(v)
		if err != nil {
			return fmt.Errorf("%sBLOB_CHECKSUMS_BYTES_PER_SECOND: %w", EnvPrefix, err)
		}
		cfg.Blob.Checksums.BytesPerSecond = n
	}
	if v, ok := lookup(EnvPrefix + "VULN_EXCEPTION_MAX_LIFETIME"); ok {
		d, err := iam.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("%sVULN_EXCEPTION_MAX_LIFETIME: %w", EnvPrefix, err)
		}
		cfg.Vulnerabilities.ExceptionMaxLifetime = iam.Duration(d)
	}

	durations := map[string]*time.Duration{
		"SHUTDOWN_TIMEOUT":               &cfg.Server.ShutdownTimeout,
		"ARTIFACTORY_AQL_TIMEOUT":        &cfg.Artifactory.AQL.Timeout,
		"ARTIFACTORY_LISTING_TIMEOUT":    &cfg.Artifactory.Listing.Timeout,
		"DATABASE_TCP_USER_TIMEOUT":      &cfg.Database.TCPUserTimeout,
		"READ_HEADER_TIMEOUT":            &cfg.Server.ReadHeaderTimeout,
		"IDLE_TIMEOUT":                   &cfg.Server.IdleTimeout,
		"STALL_TIMEOUT":                  &cfg.Server.StallTimeout,
		"AUTH_PASSWORD_MAX_WAIT":         &cfg.Auth.PasswordChecks.MaxWait,
		"AUTH_PASSWORD_CACHE_TTL":        &cfg.Auth.PasswordChecks.CacheTTL,
		"GC_INTERVAL":                    &cfg.GC.Interval,
		"BLOB_CHECKSUMS_INTERVAL":        &cfg.Blob.Checksums.Interval,
		"BLOB_CHECKSUMS_BUDGET":          &cfg.Blob.Checksums.Budget,
		"EXPORT_BACKOFF":                 &cfg.Exports.Backoff,
		"EXPORT_MAX_BACKOFF":             &cfg.Exports.MaxBackoff,
		"EXPORT_LEASE":                   &cfg.Exports.Lease,
		"WEBHOOK_BACKOFF":                &cfg.Webhooks.Backoff,
		"WEBHOOK_MAX_BACKOFF":            &cfg.Webhooks.MaxBackoff,
		"WEBHOOK_TIMEOUT":                &cfg.Webhooks.Timeout,
		"WEBHOOK_LEASE":                  &cfg.Webhooks.Lease,
		"WEBHOOK_RETENTION":              &cfg.Webhooks.Retention,
		"REPLICATION_FEED_RETENTION":     &cfg.Replication.FeedRetention,
		"REPLICATION_PULL_INTERVAL":      &cfg.Replication.PullInterval,
		"REPLICATION_MAX_BACKOFF":        &cfg.Replication.MaxBackoff,
		"REPLICATION_PEER_TIMEOUT":       &cfg.Replication.PeerTimeout,
		"REPLICATION_RECONCILE_INTERVAL": &cfg.Replication.ReconcileInterval,
		"REPLICATION_TRASH_RETENTION":    &cfg.Replication.TrashRetention,
		"GC_GRACE":                       &cfg.GC.Grace,
		"GC_UPLOAD_GRACE":                &cfg.GC.UploadGrace,
		"REMOTE_TIMEOUT":                 &cfg.Remote.Timeout,
		"REMOTE_STALL_TIMEOUT":           &cfg.Remote.StallTimeout,
		"REMOTE_RATE_LIMIT_WAIT":         &cfg.Remote.RateLimitWait,
		"SESSION_TTL":                    &cfg.Auth.SessionTTL,
		"OSV_REFRESH_INTERVAL":           &cfg.Vulnerabilities.OSV.RefreshInterval,
		"TRIVY_TIMEOUT":                  &cfg.Vulnerabilities.Trivy.Timeout,
		"TRIVY_RESCAN_AFTER":             &cfg.Vulnerabilities.Trivy.RescanAfter,
		"TOKEN_MAX_LIFETIME":             &cfg.Auth.Tokens.MaxLifetime,
		"TOKEN_DEFAULT_LIFETIME":         &cfg.Auth.Tokens.DefaultLifetime,
		"TOKEN_SSO_INACTIVITY_LIMIT":     &cfg.Auth.Tokens.SSOInactivityLimit,
		"KEY_USE_IDLE_AFTER":             (*time.Duration)(&cfg.Auth.KeyUse.IdleAfter),
		"KEY_USE_WRITE_INTERVAL":         &cfg.Auth.KeyUse.WriteInterval,
	}
	for key, dst := range durations {
		if v, ok := lookup(EnvPrefix + key); ok {
			d, err := iam.ParseDuration(v)
			if err != nil {
				return fmt.Errorf("%s%s: %w", EnvPrefix, key, err)
			}
			*dst = d
		}
	}
	return nil
}

// pathsOverlap reports whether one directory is the other or inside it.
func pathsOverlap(a, b string) bool {
	a, errA := filepath.Abs(a)
	b, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return false
	}
	inside := func(x, y string) bool {
		rel, err := filepath.Rel(y, x)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return inside(a, b) || inside(b, a)
}

// lookupWithFile reads KEY, or the file named by KEY_FILE. Setting both is an error.
func lookupWithFile(lookup LookupEnv, key string) (string, bool, error) {
	v, ok := lookup(key)
	file, fileOK := lookup(key + "_FILE")
	switch {
	case ok && fileOK:
		return "", false, fmt.Errorf("set %s or %s_FILE, not both", key, key)
	case fileOK:
		b, err := os.ReadFile(file) //nolint:gosec // G304: the operator chooses the secret file.
		if err != nil {
			return "", false, fmt.Errorf("%s_FILE: %w", key, err)
		}
		return strings.TrimRight(string(b), "\r\n"), true, nil
	}
	return v, ok, nil
}

// Validate reports every invalid setting at once.
func (c Config) Validate() error {
	var errs []error
	if _, _, err := net.SplitHostPort(c.Server.Listen); err != nil {
		errs = append(errs, fmt.Errorf("server.listen %q: %w", c.Server.Listen, err))
	}
	if c.Metrics.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Metrics.Listen); err != nil {
			errs = append(errs, fmt.Errorf("metrics.listen %q: %w", c.Metrics.Listen, err))
		} else if c.Metrics.Listen == c.Server.Listen {
			errs = append(errs, errors.New("metrics.listen must differ from server.listen"))
		}
	}
	errs = append(errs, c.Secrets.validate()...)
	if c.Server.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("server.shutdownTimeout must be positive"))
	}
	if c.Server.ReadHeaderTimeout <= 0 {
		errs = append(errs, errors.New("server.readHeaderTimeout must be positive"))
	}
	if c.Server.IdleTimeout <= 0 {
		errs = append(errs, errors.New("server.idleTimeout must be positive"))
	}
	if c.Server.StallTimeout < 0 || (c.Server.StallTimeout > 0 && c.Server.StallTimeout < time.Second) {
		errs = append(errs, errors.New("server.stallTimeout must be at least 1s, or 0s to turn it off"))
	}
	if c.Server.StallMinBytes < 1 {
		errs = append(errs, errors.New("server.stallMinBytes must be at least 1"))
	}
	if c.Server.MaxConnections < 0 {
		errs = append(errs, errors.New("server.maxConnections must not be negative (0 is no cap)"))
	}
	if c.Server.MaxInFlight < 0 || c.Server.RequestRate.PerSecond < 0 || c.Server.RequestRate.Burst < 0 {
		errs = append(errs, errors.New("server.maxInFlight and server.requestRate must not be negative (0 is off)"))
	}
	if c.Server.RequestRate.PerSecond > 0 && c.Server.RequestRate.Burst < 1 {
		errs = append(errs, errors.New("server.requestRate.burst must be at least 1 when the rate is on"))
	}
	if b := c.Server.ClientIPv6PrefixBits; b < 1 || b > 128 {
		errs = append(errs, fmt.Errorf("server.clientIPv6PrefixBits %d: must be from 1 to 128", b))
	}
	if p := c.Auth.PasswordChecks; p.CacheTTL < 0 || p.CacheSize < 0 || (p.CacheTTL > 0 && p.CacheSize < 1) {
		errs = append(errs, errors.New("auth.passwordChecks: cacheTTL and cacheSize must not be negative, and cacheSize "+
			"must be at least 1 when the cache is on"))
	}
	if p := c.Auth.PasswordChecks; p.FailuresPerMinute < 0 || p.MaxConcurrent < 0 || p.MaxPerAddress < 0 || p.MaxWait <= 0 ||
		(p.FailuresPerMinute > 0 && p.FailureBurst < 1) {
		errs = append(errs, errors.New("auth.passwordChecks: failuresPerMinute, maxConcurrent and maxPerAddress must not be negative, "+
			"failureBurst must be at least 1 when failures are limited, and maxWait must be positive"))
	}
	if t := c.Database.TCPUserTimeout; t < 0 || (t > 0 && t < time.Second) {
		errs = append(errs, fmt.Errorf("database.tcpUserTimeout %v: must be at least 1s (or 0 for the default, %v)", t, db.DefaultTCPUserTimeout))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level %q: must be debug, info, warn or error", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format %q: must be json or text", c.Log.Format))
	}
	if c.Database.URL == "" {
		errs = append(errs, errors.New("database.url (STASHYARD_DATABASE_URL) is required"))
	}
	errs = append(errs, c.Auth.validateSCIM()...)
	switch c.Storage.Type {
	case "filesystem":
		if c.Storage.Filesystem.Path == "" {
			errs = append(errs, errors.New("storage.filesystem.path is required"))
		}
	case "s3":
		if c.Storage.S3.Bucket == "" {
			errs = append(errs, errors.New("storage.s3.bucket is required"))
		}
	case "azure":
		if c.Storage.Azure.Container == "" {
			errs = append(errs, errors.New("storage.azure.container is required"))
		}
		if c.Storage.Azure.ConnectionString == "" && c.Storage.Azure.AccountURL == "" {
			errs = append(errs, errors.New("storage.azure needs connectionString or accountURL"))
		}
	default:
		errs = append(errs, fmt.Errorf("storage.type %q: must be filesystem, s3 or azure", c.Storage.Type))
	}
	if bc := c.Storage.Cache; bc.Path != "" {
		if bc.MaxSize <= 0 {
			errs = append(errs, errors.New("storage.cache.maxSize must be positive when storage.cache.path is set"))
		}
		if c.Storage.Type == "filesystem" && pathsOverlap(bc.Path, c.Storage.Filesystem.Path) {
			errs = append(errs, errors.New("storage.cache.path must be outside storage.filesystem.path, and the other way round"))
		}
	}
	if c.GC.Interval <= 0 || c.GC.Grace < time.Hour || c.GC.UploadGrace < time.Hour {
		errs = append(errs, errors.New("gc.interval must be positive, and gc.grace and gc.uploadGrace at least 1h"))
	}
	if bc := c.Blob.Checksums; bc.BytesPerSecond < 1<<20 || bc.Interval < time.Minute || bc.Budget < time.Second {
		errs = append(errs, errors.New("blob.checksums.bytesPerSecond must be at least 1MiB, blob.checksums.interval at least 1m and blob.checksums.budget at least 1s"))
	}
	if c.Jobs.Workers < 1 {
		errs = append(errs, errors.New("jobs.workers must be at least 1"))
	}
	if e := c.Exports; e.Workers < 0 || e.MaxAttempts < 1 || e.Backoff <= 0 || e.MaxBackoff < e.Backoff || e.Lease < time.Second {
		errs = append(errs, errors.New("exports.workers must not be negative, exports.maxAttempts must be at least 1, "+
			"exports.backoff positive and at most exports.maxBackoff, and exports.lease at least 1s"))
	}
	if w := c.Webhooks; w.Workers < 0 || w.MaxAttempts < 1 || w.Backoff <= 0 || w.MaxBackoff < w.Backoff ||
		w.Timeout <= 0 || w.Lease < time.Second || w.Retention < time.Hour {
		errs = append(errs, errors.New("webhooks.workers must not be negative, webhooks.maxAttempts must be at least 1, "+
			"webhooks.backoff positive and at most webhooks.maxBackoff, webhooks.timeout positive, webhooks.lease at "+
			"least 1s and webhooks.retention at least 1h"))
	}
	if c.Replication.FeedRetention < time.Hour {
		errs = append(errs, errors.New("replication.feedRetention must be at least 1h"))
	}
	if r := c.Replication; r.PullInterval < 100*time.Millisecond || r.MaxBackoff < r.PullInterval || r.StallAfter < 1 ||
		r.ReconcileInterval < 0 || (r.ReconcileInterval > 0 && r.ReconcileInterval < time.Minute) ||
		r.TrashRetention < time.Hour || r.Prefetch < 1 || r.Prefetch > 64 || r.PeerTimeout < time.Second {
		errs = append(errs, errors.New("replication.pullInterval must be at least 100ms and at most "+
			"replication.maxBackoff, replication.stallAfter at least 1, replication.reconcileInterval 0 (off) or at "+
			"least 1m, replication.trashRetention at least 1h, replication.prefetch 1-64 and replication.peerTimeout "+
			"at least 1s"))
	}
	if (c.Replication.ClientCertFile == "") != (c.Replication.ClientKeyFile == "") {
		errs = append(errs, errors.New("replication.clientCertFile and replication.clientKeyFile go together"))
	}
	if _, err := c.Webhooks.Networks(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.Webhooks.RepositoryNetworks(); err != nil {
		errs = append(errs, err)
	}
	if c.Remote.Timeout <= 0 || c.Remote.StallTimeout <= 0 || c.Remote.RateLimitWait <= 0 || c.Remote.Attempts < 1 {
		errs = append(errs, errors.New("remote.timeout, remote.stallTimeout and remote.rateLimitWait must be positive and remote.attempts at least 1"))
	}
	if c.Remote.StallMinBytes < 1 {
		errs = append(errs, errors.New("remote.stallMinBytes must be at least 1"))
	}
	if c.Remote.MaxLFSObjectSize <= 0 {
		errs = append(errs, errors.New("remote.maxLFSObjectSize must be positive"))
	}
	if c.Formats.CocoaPods.MaxUnpackedSize < 1<<20 {
		errs = append(errs, errors.New("formats.cocoapods.maxUnpackedSize must be at least 1MiB"))
	}
	a := c.Auth
	if a.SessionTTL < 5*time.Minute {
		errs = append(errs, errors.New("auth.sessionTTL must be at least 5m"))
	}
	if a.Tokens.MaxLifetime <= 0 || a.Tokens.DefaultLifetime <= 0 {
		errs = append(errs, errors.New("auth.tokens.maxLifetime and auth.tokens.defaultLifetime must be positive"))
	}
	if l := a.Tokens.SSOInactivityLimit; l != 0 && l < time.Hour {
		errs = append(errs, errors.New("auth.tokens.ssoInactivityLimit must be 0 (off) or at least 1h"))
	}
	if k := a.KeyUse; k.IdleAfter != 0 && time.Duration(k.IdleAfter) < time.Hour {
		errs = append(errs, errors.New("auth.keyUse.idleAfter must be 0 (off) or at least 1h"))
	}
	if k := a.KeyUse; k.WriteInterval < time.Second || k.WriteInterval > time.Hour {
		errs = append(errs, errors.New("auth.keyUse.writeInterval must be between 1s and 1h"))
	}
	if k := a.KeyUse; k.IPv4Prefix < 8 || k.IPv4Prefix > 32 || k.IPv6Prefix < 16 || k.IPv6Prefix > 128 {
		errs = append(errs, errors.New("auth.keyUse.ipv4Prefix must be 8-32 and ipv6Prefix 16-128"))
	}
	if a.InitialAdmin.Password != "" {
		if err := iam.CheckPasswordPolicy(a.InitialAdmin.Password); err != nil {
			errs = append(errs, fmt.Errorf("auth.initialAdmin.password: %w", err))
		}
	}
	v := c.Vulnerabilities
	if err := v.Policy.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("vulnerabilities.policy: %w", err))
	}
	if v.ExceptionMaxLifetime <= 0 {
		errs = append(errs, errors.New("vulnerabilities.exceptionMaxLifetime must be positive"))
	}
	if v.OSV.URL != "" {
		if u, err := url.Parse(v.OSV.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "file") {
			errs = append(errs, fmt.Errorf("vulnerabilities.osv.url %q must be an https://, http:// or file:// URL", v.OSV.URL))
		}
	}
	for _, f := range v.OSV.Feeds {
		if !vuln.ValidFeed(f) || f == vuln.TrivyFeed {
			errs = append(errs, fmt.Errorf("vulnerabilities.osv.feeds: %q is not an OSV ecosystem name", f))
		}
	}
	if v.OSV.RefreshInterval < 5*time.Minute {
		errs = append(errs, errors.New("vulnerabilities.osv.refreshInterval must be at least 5m"))
	}
	if t := v.TrivyDB; t.Enabled {
		if t.URL != "" {
			if u, err := url.Parse(t.URL); err != nil || u.Scheme != "file" || u.Path == "" {
				errs = append(errs, fmt.Errorf("vulnerabilities.trivyDB.url %q must be a file:// URL", t.URL))
			}
		} else if t.Repository != "" { // with neither, the DB comes only from uploads
			if _, _, _, err := vuln.ParseTrivyDBRepository(t.Repository); err != nil {
				errs = append(errs, err)
			}
		}
		for _, d := range t.Distributions {
			if !slices.Contains(vuln.TrivyDistributions(), d) {
				errs = append(errs, fmt.Errorf("vulnerabilities.trivyDB.distributions: %q must be one of %s", d,
					strings.Join(vuln.TrivyDistributions(), ", ")))
			}
		}
	}
	if ar := v.Trivy.Archives; ar.Enabled {
		if v.Trivy.Path == "" {
			errs = append(errs, errors.New("vulnerabilities.trivy.archives.enabled needs vulnerabilities.trivy.path"))
		}
		if ar.MaxSize <= 0 || ar.MaxExtractedSize <= 0 || ar.MaxFiles < 1 {
			errs = append(errs, errors.New("vulnerabilities.trivy.archives: maxSize, maxExtractedSize and maxFiles must be positive"))
		}
	}
	if t := v.Trivy; t.Path != "" {
		if t.Timeout <= 0 || t.RescanAfter < time.Minute {
			errs = append(errs, errors.New("vulnerabilities.trivy: timeout must be positive and rescanAfter at least 1m"))
		}
		if t.Server != "" {
			if u, err := url.Parse(t.Server); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				errs = append(errs, fmt.Errorf("vulnerabilities.trivy.server %q must be an absolute http or https URL", t.Server))
			}
		}
	}
	if err := a.LDAP.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.SMTP.Validate(); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, c.Artifactory.validate(c.Server.PublicURL)...)
	errs = append(errs, c.MCP.validate()...)
	if c.Server.PublicURL != "" {
		if u, err := url.Parse(c.Server.PublicURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("server.publicURL %q must be an absolute http or https URL", c.Server.PublicURL))
		}
	}
	return errors.Join(errs...)
}

// validateSCIM checks auth.scim: a positive revocation delay, and node tokens that are long enough, distinct, and
// bound to a configured OIDC or SAML provider.
func (a Auth) validateSCIM() []error {
	var errs []error
	if a.SCIM.RevokeDisabledAfter <= 0 {
		errs = append(errs, errors.New("auth.scim.revokeDisabledAfter must be positive"))
	}
	providers := map[string]bool{}
	for _, o := range a.OIDC {
		providers[o.Name] = true
	}
	for _, s := range a.SAML {
		providers[s.Name] = true
	}
	seen := map[string]bool{}
	for i, t := range a.SCIM.Tokens {
		switch {
		case !providers[t.Provider]:
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d]: provider %q is not an OIDC or SAML provider in auth.oidc or auth.saml", i, t.Provider))
		case len(t.Token) < 32:
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d]: the token must be at least 32 characters", i))
		case t.Token == a.BootstrapToken:
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d]: the token must differ from the bootstrap token", i))
		case seen[t.Token]:
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d]: the token is given twice", i))
		}
		seen[t.Token] = true
	}
	return errs
}
