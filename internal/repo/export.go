// SPDX-License-Identifier: Apache-2.0

package repo

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/secret"
)

// Export target types.
const (
	ExportAzure = "azure"
	ExportS3    = "s3"
)

// MaxExportTargets bounds the targets of one repository: every upload queues one export per target.
const MaxExportTargets = 8

var (
	exportNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// Azure container names: 3-63 characters of lowercase letters, digits and single hyphens.
	azureContainerRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9]|-[a-z0-9]){2,62}$`)
	azureAccountRE   = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	// S3 bucket names: 3-63 characters of lowercase letters, digits, dots and hyphens.
	s3BucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionRE   = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// ExportTarget copies every file uploaded to a generic local repository to an Azure Blob container or an S3
// bucket, at the same path under Prefix (docs/how-to/export-targets.md).
type ExportTarget struct {
	// Name identifies the target within the repository (1-63 characters of a-z, 0-9 and '-'). Queued exports
	// and stored credentials follow the name, so renaming a target is removing one and adding another.
	Name string `json:"name"`
	// Type is "azure" or "s3".
	Type string `json:"type"`
	// Account is the Azure storage account name (azure).
	Account string `json:"account,omitempty"`
	// Container is the Azure Blob container (azure).
	Container string `json:"container,omitempty"`
	// Bucket is the S3 bucket (s3).
	Bucket string `json:"bucket,omitempty"`
	// Region is the bucket's AWS region (s3); empty takes it from the AWS environment.
	Region string `json:"region,omitempty"`
	// Prefix is put before each file's path, e.g. "releases/" (a missing trailing slash is added).
	Prefix string `json:"prefix,omitempty"`
	// Endpoint overrides the service URL: for azure the account's blob endpoint (default
	// https://<account>.blob.core.windows.net), for s3 an S3-compatible store (path-style addressing).
	Endpoint string `json:"endpoint,omitempty"`
	// Deletes also deletes a file from the target when it is deleted from the repository.
	Deletes bool `json:"deletes"`
	// Credentials are optional: without them azure uses the node's Entra identity (DefaultAzureCredential) and s3
	// the AWS default credential chain.
	Credentials *ExportCredentials `json:"credentials,omitempty"`
}

// ExportCredentials are an export target's credentials. The secret fields are write-only, like a remote's
// password: accepted on create and update, stored encrypted, never returned; their *Set fields report whether
// one is stored. On update, omit a secret to keep the stored one, or send "" to clear it.
type ExportCredentials struct {
	// AccountKey is an Azure storage account key (azure).
	AccountKey    *string `json:"accountKey,omitempty"`
	AccountKeySet bool    `json:"accountKeySet"`
	// SASToken is an Azure shared access signature for the container, without the leading '?' (azure).
	SASToken    *string `json:"sasToken,omitempty"`
	SASTokenSet bool    `json:"sasTokenSet"`
	// AccessKeyID and SecretAccessKey are static AWS keys (s3).
	AccessKeyID        string  `json:"accessKeyID,omitempty"`
	SecretAccessKey    *string `json:"secretAccessKey,omitempty"`
	SecretAccessKeySet bool    `json:"secretAccessKeySet"`
	// RoleARN is an IAM role to assume with STS (s3), and ExternalID its external ID.
	RoleARN    string `json:"roleARN,omitempty"`
	ExternalID string `json:"externalID,omitempty"`
}

// sealed secrets of one target, as stored.
type sealedExport struct {
	AccountKey      string `json:"accountKey,omitempty"`
	SASToken        string `json:"sasToken,omitempty"`
	SecretAccessKey string `json:"secretAccessKey,omitempty"`
}

// storedExport is an export target in the repositories.config column.
type storedExport struct {
	ExportTarget
	Sealed sealedExport `json:"sealed"`
}

// ExportSecrets are a target's decrypted secrets.
type ExportSecrets struct {
	AccountKey, SASToken, SecretAccessKey string
}

// sealedExport returns the stored, encrypted secrets of the named target.
func (r *Repository) sealedExport(name string) sealedExport {
	return r.exportSealed[name]
}

// ExportTargets returns the repository's export targets (none unless it is a generic local repository).
func (r *Repository) ExportTargets() []ExportTarget {
	if r.Local == nil {
		return nil
	}
	return r.Local.ExportTargets
}

// ExportTarget returns the named export target.
func (r *Repository) ExportTarget(name string) (ExportTarget, bool) {
	for _, t := range r.ExportTargets() {
		if t.Name == name {
			return t, true
		}
	}
	return ExportTarget{}, false
}

// Key returns where a file's path goes in the target.
func (t ExportTarget) Key(path string) string { return NormalizePrefix(t.Prefix) + path }

// NormalizePrefix adds the trailing slash a non-empty prefix needs.
func NormalizePrefix(p string) string {
	if p != "" && !strings.HasSuffix(p, "/") {
		return p + "/"
	}
	return p
}

// validateExports checks the export targets of a local repository, after sealExports has set which secrets each
// target will have stored.
func validateExports(r *Repository) error {
	ts := r.Local.ExportTargets
	if len(ts) == 0 {
		return nil
	}
	if !HasFeature(r.Format, FeatureExportTargets) {
		return invalid("local.exportTargets apply to %s repositories only", FormatsWithText(FeatureExportTargets))
	}
	if len(ts) > MaxExportTargets {
		return invalid("local.exportTargets: at most %d targets", MaxExportTargets)
	}
	seen := map[string]bool{}
	for i := range ts {
		t := &ts[i]
		at := fmt.Sprintf("local.exportTargets[%d]", i)
		if !exportNameRE.MatchString(t.Name) {
			return invalid("%s.name %q must be 1-63 characters of a-z, 0-9 and '-', starting with a letter or digit", at, t.Name)
		}
		if seen[t.Name] {
			return invalid("%s.name %q is used twice", at, t.Name)
		}
		seen[t.Name] = true
		at = "export target " + t.Name
		if p := t.Prefix; p != "" && (strings.HasPrefix(p, "/") || len(p) > 512 || strings.Contains(p, "//") ||
			strings.ContainsAny(p, "\\\x00\r\n") || strings.Contains("/"+p+"/", "/../") || strings.Contains("/"+p+"/", "/./")) {
			return invalid("%s: prefix %q must be a relative path such as \"releases/\"", at, p)
		}
		var u *url.URL
		if t.Endpoint != "" {
			var err error
			u, err = url.Parse(t.Endpoint)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
				u.RawQuery != "" || u.Fragment != "" {
				return invalid("%s: endpoint %q must be an http or https URL without credentials or a query", at, t.Endpoint)
			}
		}
		c := t.Credentials
		if c == nil {
			c = &ExportCredentials{}
		}
		switch t.Type {
		case ExportAzure:
			switch {
			case !azureAccountRE.MatchString(t.Account):
				return invalid("%s: account must be the storage account name (3-24 lowercase letters and digits)", at)
			case !azureContainerRE.MatchString(t.Container):
				return invalid("%s: container %q is not a valid container name", at, t.Container)
			case t.Bucket != "" || t.Region != "":
				return invalid("%s: bucket and region apply to s3 targets only", at)
			case c.AccessKeyID != "" || c.SecretAccessKeySet || c.RoleARN != "" || c.ExternalID != "":
				return invalid("%s: accessKeyID, secretAccessKey, roleARN and externalID apply to s3 targets only", at)
			case c.AccountKeySet && c.SASTokenSet:
				return invalid("%s: set either accountKey or sasToken, not both", at)
			case u != nil && u.Scheme == "http" && !c.AccountKeySet && !loopback(u.Hostname()):
				// A SAS token or an Entra token would travel in clear text; a shared key only signs requests.
				return invalid("%s: an http:// endpoint needs accountKey credentials (a SAS or Entra token would be sent in clear text)", at)
			}
		case ExportS3:
			switch {
			case !s3BucketRE.MatchString(t.Bucket):
				return invalid("%s: bucket %q is not a valid bucket name", at, t.Bucket)
			case t.Account != "" || t.Container != "":
				return invalid("%s: account and container apply to azure targets only", at)
			case t.Region != "" && !regionRE.MatchString(t.Region):
				return invalid("%s: region %q is not a region name", at, t.Region)
			case c.AccountKeySet || c.SASTokenSet:
				return invalid("%s: accountKey and sasToken apply to azure targets only", at)
			case (c.AccessKeyID != "") != c.SecretAccessKeySet:
				return invalid("%s: set accessKeyID and secretAccessKey together", at)
			case c.RoleARN != "" && !strings.HasPrefix(c.RoleARN, "arn:"):
				return invalid("%s: roleARN must be an ARN (arn:aws:iam::<account>:role/<name>)", at)
			case c.ExternalID != "" && c.RoleARN == "":
				return invalid("%s: externalID needs a roleARN", at)
			}
		default:
			return invalid("%s: type must be %q or %q", at, ExportAzure, ExportS3)
		}
	}
	return nil
}

// sealExports encrypts newly supplied secrets of r's export targets, carries over the stored ones of targets of the
// same name and type in cur when none was supplied, and sets the *Set flags. It runs before validation, which needs them.
// Carried-over secrets are re-wrapped with the current master key (box.Upgrade), so an update never writes back a
// value on an old key.
func sealExports(r *Repository, cur *Repository, box *secret.Box) error {
	r.exportSealed = nil
	if r.Local == nil {
		return nil
	}
	for i := range r.Local.ExportTargets {
		t := &r.Local.ExportTargets[i]
		var old sealedExport
		if cur != nil {
			// Secrets carry over to a target of the same name and type.
			if prev, ok := cur.ExportTarget(t.Name); ok && prev.Type == t.Type {
				old = cur.sealedExport(t.Name)
				old.AccountKey, old.SASToken = box.Upgrade(old.AccountKey), box.Upgrade(old.SASToken)
				old.SecretAccessKey = box.Upgrade(old.SecretAccessKey)
			}
		}
		if t.Credentials == nil {
			t.Credentials = &ExportCredentials{}
		}
		c := t.Credentials
		var s sealedExport
		var err error
		if s.AccountKey, err = sealOne(c.AccountKey, old.AccountKey, box.Seal); err != nil {
			return err
		}
		if s.SASToken, err = sealOne(c.SASToken, old.SASToken, box.Seal); err != nil {
			return err
		}
		if s.SecretAccessKey, err = sealOne(c.SecretAccessKey, old.SecretAccessKey, box.Seal); err != nil {
			return err
		}
		c.AccountKey, c.SASToken, c.SecretAccessKey = nil, nil, nil
		c.AccountKeySet, c.SASTokenSet, c.SecretAccessKeySet = s.AccountKey != "", s.SASToken != "", s.SecretAccessKey != ""
		if r.exportSealed == nil {
			r.exportSealed = map[string]sealedExport{}
		}
		r.exportSealed[t.Name] = s
	}
	return nil
}

func sealOne(v *string, old string, seal func(string) (string, error)) (string, error) {
	switch {
	case v == nil:
		return old, nil
	case *v == "":
		return "", nil
	default:
		s, err := seal(*v)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		return s, nil
	}
}

// OpenExportSecrets decrypts the named target's stored secrets with open.
func (r *Repository) OpenExportSecrets(name string, open func(string) (string, error)) (ExportSecrets, error) {
	s := r.sealedExport(name)
	var out ExportSecrets
	for _, f := range []struct {
		sealed string
		dst    *string
	}{{s.AccountKey, &out.AccountKey}, {s.SASToken, &out.SASToken}, {s.SecretAccessKey, &out.SecretAccessKey}} {
		if f.sealed == "" {
			continue
		}
		v, err := open(f.sealed)
		if err != nil {
			return ExportSecrets{}, fmt.Errorf("decrypt the credentials of export target %s: %w", name, err)
		}
		*f.dst = v
	}
	return out, nil
}

// ExportFingerprint changes whenever the named target's settings or stored secrets change, so clients built for
// it can be cached until then.
func (r *Repository) ExportFingerprint(name string) string {
	t, _ := r.ExportTarget(name)
	s := r.sealedExport(name)
	c := ExportCredentials{}
	if t.Credentials != nil {
		c = *t.Credentials
	}
	return strings.Join([]string{t.Type, t.Account, t.Container, t.Bucket, t.Region, t.Endpoint, c.AccessKeyID,
		c.RoleARN, c.ExternalID, s.AccountKey, s.SASToken, s.SecretAccessKey}, "\x00")
}

func cloneExports(ts []ExportTarget) []ExportTarget {
	if ts == nil {
		return nil
	}
	out := make([]ExportTarget, len(ts))
	for i, t := range ts {
		if t.Credentials != nil {
			c := *t.Credentials
			c.AccountKey, c.SASToken, c.SecretAccessKey = nil, nil, nil
			t.Credentials = &c
		}
		out[i] = t
	}
	return out
}
