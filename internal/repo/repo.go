// SPDX-License-Identifier: Apache-2.0

// Package repo stores repository definitions: local, remote and virtual repositories of each format.
package repo

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/quota"
)

// Kind is local, remote or virtual.
type Kind string

// Repository kinds.
const (
	Local   Kind = "local"
	Remote  Kind = "remote"
	Virtual Kind = "virtual"
)

// Errors.
var (
	ErrNotFound = errors.New("repository not found")
	ErrExists   = errors.New("repository already exists")
	ErrInUse    = errors.New("repository is a member of a virtual repository")
	// ErrInRelease means virtual repository releases belong to the repository or reference its artifacts.
	ErrInRelease = errors.New("repository is used by virtual repository releases or builds")
	ErrInvalid   = errors.New("invalid repository")
	ErrHeld      = errors.New("repository has artifacts under legal hold")
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidName reports whether s is a valid repository name.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// Repository is a repository definition. Exactly one of Local, Remote and Virtual is set, matching Kind.
type Repository struct {
	ID          int64  `json:"-"`
	Name        string `json:"name"`
	Format      string `json:"format"`
	Kind        Kind   `json:"kind"`
	Description string `json:"description,omitempty"`
	// AnonymousRead lets callers without credentials read the repository.
	AnonymousRead bool           `json:"anonymousRead"`
	Local         *LocalConfig   `json:"local,omitempty"`
	Remote        *RemoteConfig  `json:"remote,omitempty"`
	Virtual       *VirtualConfig `json:"virtual,omitempty"`
	// Vulnerabilities overrides the global vulnerability policy for downloads through this repository; unset
	// fields inherit the global value.
	Vulnerabilities *VulnPolicy `json:"vulnerabilities,omitempty"`
	// Cleanup is the repository's cleanup and retention policy (local and remote repositories).
	Cleanup   *CleanupPolicy `json:"cleanup,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`
	UpdatedAt time.Time      `json:"updatedAt"`
	// ReplicationFencedAt is set while the repository is fenced for the promotion of a replica at another site
	// (docs/replication.md): it accepts no change. Read-only: only stashyard admin replication fence and unfence change
	// it.
	ReplicationFencedAt *time.Time `json:"replicationFencedAt,omitempty"`

	// exportSealed holds the encrypted secrets of the export targets, by target name.
	exportSealed map[string]sealedExport
}

// LocalConfig configures a hosted repository.
type LocalConfig struct {
	// AllowOverwrite lets an upload replace an existing artifact at the same path. It is the default for paths no
	// overwrite rule matches.
	AllowOverwrite bool `json:"allowOverwrite"`
	// OverwriteRules decide for the paths they match whether an upload may replace an existing artifact, before
	// AllowOverwrite: the first rule whose pattern matches decides (see CanOverwrite).
	OverwriteRules []OverwriteRule `json:"overwriteRules,omitempty"`
	// MaxUploadSize caps a single upload in bytes; 0 means no limit.
	MaxUploadSize int64 `json:"maxUploadSize,omitempty"`
	// VersionPolicy restricts the versions a Maven repository accepts: "releases", "snapshots", or "" for both. It
	// applies to formats with FeatureVersionPolicy.
	VersionPolicy string `json:"versionPolicy,omitempty"`
	// Distribution is the distribution release an apt, apk or rpm repository holds packages of ("debian:12",
	// "ubuntu:22.04", "alpine:v3.18", "rocky:9", "almalinux:9", "rhel:9"). The vulnerability gate needs it to check them.
	Distribution string `json:"distribution,omitempty"`
	// ExportTargets copy every file uploaded to a generic repository to Azure Blob containers or S3 buckets
	// (docs/how-to/export-targets.md).
	ExportTargets []ExportTarget `json:"exportTargets,omitempty"`
	// Quota limits the repository's storage (docs/how-to/storage-quotas.md); nil means no limits.
	Quota *quota.Limits `json:"quota,omitempty"`
	// Replication publishes the repository's changes to peer sites (docs/replication.md); nil means off.
	Replication *Replication `json:"replication,omitempty"`
	// Replica makes the repository a read-only replica of a repository whose home is a peer site
	// (docs/replication.md); nil means the repository is its own home.
	Replica *Replica `json:"replica,omitempty"`
}

// Replica makes a local repository a read-only copy of a repository at its home, a peer site, which this site pulls
// from (ADR 0018). Users cannot write to it: the home is the only site that accepts writes.
type Replica struct {
	// Peer names the home site (stashyard admin replication peers), with its URL and the replication key to pull with.
	Peer string `json:"peer"`
	// Repository is the repository's name at the home; the replica's own name if empty.
	Repository string `json:"repository,omitempty"`
	// Include and Exclude are path patterns: only the paths an include pattern matches (all, without one) and no
	// exclude pattern matches are replicated.
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

// keepHome gives r, an update of cur, what cur copied from its home when both are replicas: the definition that
// shapes serving (description, overwrite rules, upload size, version policy, distribution) is the home's
// (docs/replication.md), so an update through the API or config as code keeps it, and replication alone changes it
// (Store.UpdateFromHome). Config as code can then declare a replica without its home's values, without the two
// undoing each other.
func (r *Repository) keepHome(cur *Repository) {
	if !r.IsReplica() || !cur.IsReplica() {
		return
	}
	r.Description = cur.Description
	l, c := r.Local, cur.Local
	l.AllowOverwrite, l.OverwriteRules, l.MaxUploadSize = c.AllowOverwrite, c.OverwriteRules, c.MaxUploadSize
	l.VersionPolicy, l.Distribution = c.VersionPolicy, c.Distribution
}

// HomeRepository is the repository's name at its home.
func (r *Replica) HomeRepository(own string) string {
	if r.Repository != "" {
		return r.Repository
	}
	return own
}

// Validate checks the replica definition alone, as a repository's validation does.
func (r *Replica) Validate() error { return r.validate() }

func (r *Replica) validate() error {
	if !PeerNameRE.MatchString(r.Peer) {
		return invalid("local.replica.peer: %q must name a replication peer: 1-63 characters of a-z, 0-9 and '-'", r.Peer)
	}
	if r.Repository != "" && !nameRE.MatchString(r.Repository) {
		return invalid("local.replica.repository: %q is not a repository name", r.Repository)
	}
	for _, p := range append(slices.Clone(r.Include), r.Exclude...) {
		if p == "" || pathmatch.Validate(p) != nil {
			return invalid("local.replica: include and exclude must be path patterns: %q", p)
		}
	}
	return nil
}

// Fenced reports whether the repository is fenced for the promotion of a replica at another site: read-only.
func (r *Repository) Fenced() bool { return r.ReplicationFencedAt != nil }

// IsReplica reports whether the repository is a read-only replica of a repository whose home is a peer site.
func (r *Repository) IsReplica() bool {
	return r.Kind == Local && r.Local != nil && r.Local.Replica != nil
}

// Replication makes a local repository's changes available to peer sites (ADR 0018). This site is the
// repository's home: the only site that accepts writes to it.
type Replication struct {
	// Enabled writes every change of the repository to the replication feed, in the transaction that commits it.
	Enabled bool `json:"enabled"`
	// Peers names the peer sites (stashyard admin replication peers) whose replication keys may read the repository.
	Peers []string `json:"peers,omitempty"`
}

// PeerNameRE matches a replication peer's name.
var PeerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Validate checks the peer names.
func (r *Replication) Validate() error {
	seen := map[string]bool{}
	for _, p := range r.Peers {
		if !PeerNameRE.MatchString(p) {
			return invalid("local.replication.peers: %q must be 1-63 characters of a-z, 0-9 and '-', starting with a letter or digit", p)
		}
		if seen[p] {
			return invalid("local.replication.peers: %q is listed twice", p)
		}
		seen[p] = true
	}
	return nil
}

// Replicated reports whether the repository's changes go to the replication feed.
func (r *Repository) Replicated() bool {
	return r.Kind == Local && r.Local != nil && r.Local.Replication != nil && r.Local.Replication.Enabled
}

// OverwriteRule lets uploads replace the artifacts at the paths its pattern matches, or makes them immutable.
type OverwriteRule struct {
	// Pattern is a path pattern (see internal/pathmatch), e.g. "nightly/**". Docker repositories match it against
	// "<image>/<tag>", as cleanup rules do: "**/latest", "team/app/v*".
	Pattern string `json:"pattern"`
	// Allow lets an upload replace what is stored at a matching path; false makes it immutable.
	Allow bool `json:"allow"`
}

// CanOverwrite reports whether an upload may replace the artifact stored at path: the first overwrite rule whose
// pattern matches decides, and AllowOverwrite decides for paths no rule matches. Uploading the same content again
// is not an overwrite, except in npm, where an immutable version is published once even with the same tarball, as
// on the npm registry; formats keep the rules of their protocols above this (docs/how-to/overwrite-rules.md).
func (l *LocalConfig) CanOverwrite(path string) bool {
	if l == nil {
		return false
	}
	for _, r := range l.OverwriteRules {
		if pathmatch.Match(r.Pattern, path) {
			return r.Allow
		}
	}
	return l.AllowOverwrite
}

func validateOverwriteRules(rules []OverwriteRule) error {
	for i, r := range rules {
		where := fmt.Sprintf("local.overwriteRules[%d]", i)
		if r.Pattern == "" || strings.HasPrefix(r.Pattern, "/") {
			return invalidField(where+".pattern", "%s: pattern %q must be non-empty and relative (e.g. \"nightly/**\")", where, r.Pattern)
		}
		// Stored paths are clean and slash-separated, so these patterns could never match.
		switch {
		case strings.Contains(r.Pattern, "\\"):
			return invalidField(where+".pattern", "%s: pattern %q must use / to separate folders, not \\", where, r.Pattern)
		case strings.HasSuffix(r.Pattern, "/"):
			return invalidField(where+".pattern", "%s: pattern %q must not end with / (write %q for a folder and everything in it)", where,
				r.Pattern, r.Pattern+"**")
		}
		for _, seg := range strings.Split(r.Pattern, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return invalidField(where+".pattern", "%s: pattern %q must not have empty, \".\" or \"..\" segments", where, r.Pattern)
			}
		}
		if err := pathmatch.Validate(r.Pattern); err != nil {
			return invalidField(where+".pattern", "%s: %v", where, err)
		}
	}
	return nil
}

// RemoteConfig configures a caching proxy of one upstream.
type RemoteConfig struct {
	// URL is the upstream base URL, e.g. "https://registry.example.org/files".
	URL      string `json:"url"`
	Username string `json:"username,omitempty"`
	// Password is write-only: it is accepted on create and update, stored encrypted, and never returned.
	// On update, omit it to keep the stored password, or send "" to clear it.
	Password *string `json:"password,omitempty"`
	// PasswordSet reports whether a password is stored. It is output only.
	PasswordSet bool `json:"passwordSet"`
	// Offline serves only what is already cached and never contacts the upstream.
	Offline bool `json:"offline"`
	// MetadataTTL is how long mutable upstream metadata is cached before it is re-checked.
	MetadataTTL Duration `json:"metadataTTL,omitempty"`
	// Timeout bounds connecting to the upstream and waiting for its response headers.
	Timeout Duration `json:"timeout,omitempty"`
	// RateLimitWait is how long a download keeps retrying an upstream that rate limits it (429 or 503) before the
	// client gets a 503 with Retry-After. Zero means the server's remote.rateLimitWait.
	RateLimitWait Duration `json:"rateLimitWait,omitempty"`
	// Include and Exclude are path patterns (see internal/pathmatch). A path is fetched only if it matches an
	// Include pattern (or Include is empty) and no Exclude pattern.
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	// FileHosts are hosts other than the upstream's that files may be fetched from, for formats whose index links
	// files elsewhere (PyPI: pypi.org links files.pythonhosted.org, the default for it). Files from them must have
	// a digest in the index. Go remotes also proxy the checksum databases named here, besides sum.golang.org.
	FileHosts []string `json:"fileHosts,omitempty"`
	// SumdbKeys are verifier keys of checksum databases a Go remote proxies (named in FileHosts), in the go
	// command's GOSUMDB form "<name>+<hash>+<key>". With a database's key, the remote verifies its tree notes and
	// serves every lookup with one verified tree, so clients verify with the database unreachable; without one, it
	// passes the database's answers through. sum.golang.org's key is built in.
	SumdbKeys []string `json:"sumdbKeys,omitempty"`
	// CloudAuth gets the upstream's credentials from a cloud identity (docker remotes of Amazon ECR or Azure
	// Container Registry). Username and Password then hold that identity's static credentials, if any.
	CloudAuth *CloudAuth `json:"cloudAuth,omitempty"`
	// Distribution is the distribution release an apt, apk or rpm remote proxies ("debian:12"); see
	// LocalConfig.Distribution.
	Distribution string `json:"distribution,omitempty"`

	sealedPassword string
}

// Cloud identity types for CloudAuth.
const (
	CloudECR = "ecr"
	CloudACR = "acr"
)

// CloudAuth configures how a remote gets registry credentials from a cloud identity.
type CloudAuth struct {
	// Type is "ecr" (Amazon ECR: username and password are an access key ID and secret access key, or empty for
	// the AWS default chain) or "acr" (Azure Container Registry: username and password are a service principal's
	// client ID and secret, or empty for workload identity or managed identity).
	Type string `json:"type"`
	// Region is the ECR registry's AWS region; empty takes it from the registry host.
	Region string `json:"region,omitempty"`
	// RoleARN is an IAM role to assume with STS before asking ECR for a token, and ExternalID its external ID.
	RoleARN    string `json:"roleARN,omitempty"`
	ExternalID string `json:"externalID,omitempty"`
	// TenantID is the Entra ID tenant of an ACR service principal or workload identity; empty uses AZURE_TENANT_ID.
	TenantID string `json:"tenantID,omitempty"`
}

// SealedPassword returns the stored, encrypted password ("" if none).
func (r *RemoteConfig) SealedPassword() string { return r.sealedPassword }

// VirtualConfig configures an aggregate over other repositories of the same format.
type VirtualConfig struct {
	// Members are repository names, searched in order.
	Members []string `json:"members"`
	// DefaultDeploy is the local member that uploads to the virtual repository go to; empty means read-only.
	DefaultDeploy string `json:"defaultDeploy,omitempty"`
}

// Vulnerability policy modes.
const (
	VulnBlock      = "block"
	VulnReportOnly = "report-only"
	VulnOff        = "off"
)

// VulnPolicy configures the vulnerability gate (requirements §6). In a repository, unset fields inherit the
// global policy.
type VulnPolicy struct {
	// Mode is block, report-only or off.
	Mode string `json:"mode,omitempty" yaml:"mode"`
	// Severities that count: any of critical, high, medium, low, unknown. Unset (null) inherits; an empty list
	// counts none.
	Severities []string `json:"severities" yaml:"severities"`
	// FixedOnly counts only vulnerabilities that have a fixed version. Unset means true for remote repositories
	// and false otherwise.
	FixedOnly *bool `json:"fixedOnly,omitempty" yaml:"fixedOnly"`
	// Licenses allows or denies SPDX license identifiers. An artifact with a denied license, or none of the
	// allowed ones (when Allow is set), is blocked. Artifacts whose license is unknown are not checked.
	Licenses *LicensePolicy `json:"licenses,omitempty" yaml:"licenses"`
	// MinAge blocks package versions published upstream less than this long ago; 0 turns the rule off.
	MinAge *Duration `json:"minAge,omitempty" yaml:"minAge"`
}

// LicensePolicy lists SPDX license identifiers.
type LicensePolicy struct {
	Allow []string `json:"allow,omitempty" yaml:"allow"`
	Deny  []string `json:"deny,omitempty" yaml:"deny"`
}

var vulnSeverities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "unknown": true}

// Validate checks the policy's values.
func (p *VulnPolicy) Validate() error {
	switch p.Mode {
	case "", VulnBlock, VulnReportOnly, VulnOff:
	default:
		return invalidField("vulnerabilities.mode", "vulnerabilities.mode %q must be block, report-only or off", p.Mode)
	}
	for _, s := range p.Severities {
		if !vulnSeverities[s] {
			return invalidField("vulnerabilities.severities", "vulnerabilities.severities: %q must be critical, high, medium, low or unknown", s)
		}
	}
	if p.MinAge != nil && *p.MinAge < 0 {
		return invalidField("vulnerabilities.minAge", "vulnerabilities.minAge must not be negative")
	}
	return nil
}

// Duration is a time.Duration that encodes as a Go duration string ("30s", "1h").
type Duration time.Duration

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"30s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// UnmarshalText implements encoding.TextUnmarshaler, for YAML configuration.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// fieldError is an invalid repository whose problem is one field of the request; the API names the field in its
// error body (internal/httpx, FieldOf), and the portal shows the message next to it.
type fieldError struct {
	field string
	err   error
}

func (e *fieldError) Error() string { return e.err.Error() }
func (e *fieldError) Unwrap() error { return e.err }

// ErrorField returns the field, as a JSON path such as "remote.url".
func (e *fieldError) ErrorField() string { return e.field }

// invalidField is invalid, about the request field field.
func invalidField(field, format string, args ...any) error {
	return &fieldError{field: field, err: invalid(format, args...)}
}

// ReservedName cannot name a repository or permission target: the portal uses it for the page that creates one.
const ReservedName = "new"

// validate checks everything that does not need the database.
func (r *Repository) validate(formatKnown func(string) bool) error {
	if !nameRE.MatchString(r.Name) {
		return invalidField("name", "name %q must be 1-64 characters of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", r.Name)
	}
	if r.Name == ReservedName {
		return invalidField("name", "name %q is reserved (the portal's page for a new repository)", r.Name)
	}
	if formatKnown != nil && !formatKnown(r.Format) {
		return invalidField("format", "unknown format %q", r.Format)
	}
	if r.Vulnerabilities != nil {
		if err := r.Vulnerabilities.Validate(); err != nil {
			return err
		}
	}
	if r.Cleanup != nil {
		if r.Kind == Virtual {
			return invalid("virtual repositories store nothing to clean up; set cleanup on their members")
		}
		if err := r.Cleanup.Validate(); err != nil {
			return err
		}
	}
	set := 0
	for _, ok := range []bool{r.Local != nil, r.Remote != nil, r.Virtual != nil} {
		if ok {
			set++
		}
	}
	if set > 1 {
		return invalid("set only the configuration block matching kind %q", r.Kind)
	}
	switch r.Kind {
	case Local:
		if r.Local == nil {
			r.Local = &LocalConfig{}
		}
		if r.Local.MaxUploadSize < 0 {
			return invalidField("local.maxUploadSize", "local.maxUploadSize must not be negative")
		}
		switch r.Local.VersionPolicy {
		case "":
		case "releases", "snapshots":
			if !HasFeature(r.Format, FeatureVersionPolicy) {
				return invalidField("local.versionPolicy", "local.versionPolicy applies to %s repositories only", FormatsWithText(FeatureVersionPolicy))
			}
		default:
			return invalidField("local.versionPolicy", "local.versionPolicy must be \"releases\", \"snapshots\" or empty")
		}
		if _, msg := parseDistribution(r.Format, r.Local.Distribution); msg != "" {
			return invalid("local.%s", msg)
		}
		if err := validateOverwriteRules(r.Local.OverwriteRules); err != nil {
			return err
		}
		if err := validateExports(r); err != nil {
			return err
		}
		if r.Local.Quota.IsZero() {
			r.Local.Quota = nil
		} else if err := r.Local.Quota.Validate(); err != nil {
			return invalid("local.%s", err)
		}
		if r.Local.Replication != nil {
			if err := r.Local.Replication.Validate(); err != nil {
				return err
			}
		}
		if r.Local.Replica != nil {
			if r.Local.Replication != nil && r.Local.Replication.Enabled {
				return invalid("a replica (local.replica) cannot also be the home of replication (local.replication): " +
					"only its home site writes it")
			}
			if err := r.Local.Replica.validate(); err != nil {
				return err
			}
		}
	case Remote:
		if r.Remote == nil {
			return invalidField("remote.url", "remote repositories need a remote block with a url")
		}
		u, err := url.Parse(r.Remote.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return invalidField("remote.url", "remote.url %q must be an absolute http or https URL", r.Remote.URL)
		}
		if u.User != nil {
			return invalidField("remote.url", "put upstream credentials in remote.username and remote.password, not in the URL")
		}
		if r.Remote.MetadataTTL < 0 || r.Remote.Timeout < 0 || r.Remote.RateLimitWait < 0 {
			return invalid("remote durations must not be negative")
		}
		for _, h := range r.Remote.FileHosts {
			if h == "" || len(h) > 253 || strings.ContainsAny(h, "/@?#* \t") {
				return invalidField("remote.fileHosts", "remote.fileHosts entry %q must be a host name, optionally with a port", h)
			}
		}
		for _, k := range r.Remote.SumdbKeys {
			if _, err := note.NewVerifier(k); err != nil {
				return invalidField("remote.sumdbKeys", "remote.sumdbKeys entry %q is not a checksum database verifier key (<name>+<hash>+<key>)", k)
			}
		}
		if _, msg := parseDistribution(r.Format, r.Remote.Distribution); msg != "" {
			return invalid("remote.%s", msg)
		}
		if ca := r.Remote.CloudAuth; ca != nil {
			switch {
			case !HasFeature(r.Format, FeatureCloudAuth):
				return invalid("remote.cloudAuth applies to %s repositories only", FormatsWithText(FeatureCloudAuth))
			case ca.Type != CloudECR && ca.Type != CloudACR:
				return invalid("remote.cloudAuth.type must be %q or %q", CloudECR, CloudACR)
			case ca.Type == CloudACR && (ca.Region != "" || ca.RoleARN != "" || ca.ExternalID != ""):
				return invalid("remote.cloudAuth region, roleARN and externalID apply to ecr only")
			case ca.Type == CloudECR && ca.TenantID != "":
				return invalid("remote.cloudAuth.tenantID applies to acr only")
			case ca.RoleARN != "" && !strings.HasPrefix(ca.RoleARN, "arn:"):
				return invalid("remote.cloudAuth.roleARN must be an ARN (arn:aws:iam::<account>:role/<name>)")
			case ca.ExternalID != "" && ca.RoleARN == "":
				return invalid("remote.cloudAuth.externalID needs a roleARN")
			case u.Scheme != "https" && !loopback(u.Hostname()):
				return invalid("remote.cloudAuth needs an https:// URL: registry credentials are not sent in clear text")
			}
		}
	case Virtual:
		if r.Virtual == nil {
			return invalidField("virtual.members", "virtual repositories need a virtual block with members")
		}
		seen := map[string]bool{}
		for _, m := range r.Virtual.Members {
			if m == r.Name {
				return invalidField("virtual.members", "a virtual repository cannot contain itself")
			}
			if seen[m] {
				return invalidField("virtual.members", "member %q listed twice", m)
			}
			seen[m] = true
		}
		if r.Virtual.DefaultDeploy != "" && !seen[r.Virtual.DefaultDeploy] {
			return invalidField("virtual.defaultDeploy", "virtual.defaultDeploy %q must be one of the members", r.Virtual.DefaultDeploy)
		}
	default:
		return invalidField("kind", "kind must be local, remote or virtual")
	}
	return nil
}

// storedConfig is what goes in the repositories.config column.
type storedConfig struct {
	AnonymousRead   bool           `json:"anonymousRead,omitempty"`
	Vulnerabilities *VulnPolicy    `json:"vulnerabilities,omitempty"`
	Cleanup         *CleanupPolicy `json:"cleanup,omitempty"`
	Local           *LocalConfig   `json:"local,omitempty"`
	Remote          *storedRemote  `json:"remote,omitempty"`
	// DefaultDeploy for virtual repositories; members live in virtual_members.
	DefaultDeploy string `json:"defaultDeploy,omitempty"`
	// ExportTargets of a local repository, with their sealed secrets. The export outbox reads them in SQL.
	ExportTargets []storedExport `json:"exportTargets,omitempty"`
}

type storedRemote struct {
	URL            string     `json:"url"`
	Username       string     `json:"username,omitempty"`
	SealedPassword string     `json:"sealedPassword,omitempty"`
	Offline        bool       `json:"offline,omitempty"`
	MetadataTTL    Duration   `json:"metadataTTL,omitempty"`
	Timeout        Duration   `json:"timeout,omitempty"`
	RateLimitWait  Duration   `json:"rateLimitWait,omitempty"`
	Include        []string   `json:"include,omitempty"`
	Exclude        []string   `json:"exclude,omitempty"`
	FileHosts      []string   `json:"fileHosts,omitempty"`
	SumdbKeys      []string   `json:"sumdbKeys,omitempty"`
	CloudAuth      *CloudAuth `json:"cloudAuth,omitempty"`
	Distribution   string     `json:"distribution,omitempty"`
}

func (r *Repository) toStored() storedConfig {
	sc := storedConfig{Local: r.Local, AnonymousRead: r.AnonymousRead, Vulnerabilities: r.Vulnerabilities,
		Cleanup: r.Cleanup}
	if r.Local != nil && len(r.Local.ExportTargets) > 0 {
		l := *r.Local
		l.ExportTargets = nil
		sc.Local = &l
		for _, t := range cloneExports(r.Local.ExportTargets) {
			if t.Credentials != nil {
				// Only the settings: the *Set flags are derived from the sealed secrets when loading.
				t.Credentials.AccountKeySet, t.Credentials.SASTokenSet, t.Credentials.SecretAccessKeySet = false, false, false
				if *t.Credentials == (ExportCredentials{}) {
					t.Credentials = nil
				}
			}
			sc.ExportTargets = append(sc.ExportTargets, storedExport{ExportTarget: t, Sealed: r.exportSealed[t.Name]})
		}
	}
	if r.Remote != nil {
		sc.Remote = &storedRemote{
			URL: r.Remote.URL, Username: r.Remote.Username, SealedPassword: r.Remote.sealedPassword,
			Offline: r.Remote.Offline, MetadataTTL: r.Remote.MetadataTTL, Timeout: r.Remote.Timeout,
			RateLimitWait: r.Remote.RateLimitWait, Include: r.Remote.Include, Exclude: r.Remote.Exclude,
			FileHosts: r.Remote.FileHosts,
			SumdbKeys: r.Remote.SumdbKeys, CloudAuth: r.Remote.CloudAuth, Distribution: r.Remote.Distribution,
		}
	}
	if r.Virtual != nil {
		sc.DefaultDeploy = r.Virtual.DefaultDeploy
	}
	return sc
}

func (r *Repository) fromStored(sc storedConfig, members []string) {
	r.AnonymousRead = sc.AnonymousRead
	r.Vulnerabilities = sc.Vulnerabilities
	r.Cleanup = sc.Cleanup
	switch r.Kind {
	case Local:
		r.Local = sc.Local
		if r.Local == nil {
			r.Local = &LocalConfig{}
		}
		for _, se := range sc.ExportTargets {
			t := se.ExportTarget
			c := ExportCredentials{}
			if t.Credentials != nil {
				c = *t.Credentials
			}
			c.AccountKeySet, c.SASTokenSet, c.SecretAccessKeySet = se.Sealed.AccountKey != "", se.Sealed.SASToken != "",
				se.Sealed.SecretAccessKey != ""
			t.Credentials = &c
			r.Local.ExportTargets = append(r.Local.ExportTargets, t)
			if r.exportSealed == nil {
				r.exportSealed = map[string]sealedExport{}
			}
			r.exportSealed[t.Name] = se.Sealed
		}
	case Remote:
		if sc.Remote != nil {
			r.Remote = &RemoteConfig{
				URL: sc.Remote.URL, Username: sc.Remote.Username, sealedPassword: sc.Remote.SealedPassword,
				PasswordSet: sc.Remote.SealedPassword != "", Offline: sc.Remote.Offline,
				MetadataTTL: sc.Remote.MetadataTTL, Timeout: sc.Remote.Timeout, RateLimitWait: sc.Remote.RateLimitWait,
				Include: sc.Remote.Include, Exclude: sc.Remote.Exclude, FileHosts: sc.Remote.FileHosts,
				SumdbKeys: sc.Remote.SumdbKeys, CloudAuth: sc.Remote.CloudAuth, Distribution: sc.Remote.Distribution,
			}
		}
	case Virtual:
		if members == nil {
			members = []string{}
		}
		r.Virtual = &VirtualConfig{Members: members, DefaultDeploy: sc.DefaultDeploy}
	}
}

// Clone returns a deep copy, so cached values are never shared with callers that modify them.
func (r *Repository) Clone() *Repository {
	c := *r
	if r.Local != nil {
		l := *r.Local
		l.ExportTargets = cloneExports(r.Local.ExportTargets)
		l.OverwriteRules = slices.Clone(r.Local.OverwriteRules)
		if r.Local.Quota != nil {
			q := *r.Local.Quota
			l.Quota = &q
		}
		if r.Local.Replication != nil {
			rep := *r.Local.Replication
			rep.Peers = slices.Clone(r.Local.Replication.Peers)
			l.Replication = &rep
		}
		if r.Local.Replica != nil {
			rep := *r.Local.Replica
			rep.Include, rep.Exclude = slices.Clone(rep.Include), slices.Clone(rep.Exclude)
			l.Replica = &rep
		}
		c.Local = &l
	}
	if r.Remote != nil {
		rc := *r.Remote
		rc.Include = append([]string(nil), r.Remote.Include...)
		rc.Exclude = append([]string(nil), r.Remote.Exclude...)
		rc.FileHosts = append([]string(nil), r.Remote.FileHosts...)
		rc.SumdbKeys = append([]string(nil), r.Remote.SumdbKeys...)
		if r.Remote.CloudAuth != nil {
			ca := *r.Remote.CloudAuth
			rc.CloudAuth = &ca
		}
		rc.Password = nil
		c.Remote = &rc
	}
	if r.Virtual != nil {
		v := *r.Virtual
		v.Members = append([]string(nil), r.Virtual.Members...)
		c.Virtual = &v
	}
	if r.Vulnerabilities != nil {
		c.Vulnerabilities = r.Vulnerabilities.Clone()
	}
	if r.Cleanup != nil {
		c.Cleanup = r.Cleanup.Clone()
	}
	return &c
}

// Clone returns a deep copy.
func (p *VulnPolicy) Clone() *VulnPolicy {
	c := *p
	if p.Severities != nil {
		c.Severities = append([]string{}, p.Severities...) // an empty list (count none) must stay non-nil
	}
	if p.FixedOnly != nil {
		v := *p.FixedOnly
		c.FixedOnly = &v
	}
	if p.MinAge != nil {
		v := *p.MinAge
		c.MinAge = &v
	}
	if p.Licenses != nil {
		c.Licenses = &LicensePolicy{Allow: append([]string(nil), p.Licenses.Allow...),
			Deny: append([]string(nil), p.Licenses.Deny...)}
	}
	return &c
}

// loopback reports whether host names this machine (for tests against a local registry).
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
