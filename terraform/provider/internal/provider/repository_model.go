// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

// The stashyard_repository model and its mapping to and from apimodel.Repository.

type repositoryModel struct {
	ID              types.String        `tfsdk:"id"`
	Name            types.String        `tfsdk:"name"`
	Format          types.String        `tfsdk:"format"`
	Type            types.String        `tfsdk:"type"`
	Description     types.String        `tfsdk:"description"`
	AnonymousRead   types.Bool          `tfsdk:"anonymous_read"`
	Local           *localModel         `tfsdk:"local"`
	Remote          *remoteModel        `tfsdk:"remote"`
	Virtual         *virtualModel       `tfsdk:"virtual"`
	Vulnerabilities *vulnPolicyModel    `tfsdk:"vulnerabilities"`
	Cleanup         *cleanupPolicyModel `tfsdk:"cleanup"`
}

type localModel struct {
	AllowOverwrite types.Bool           `tfsdk:"allow_overwrite"`
	OverwriteRules []overwriteRuleModel `tfsdk:"overwrite_rules"`
	MaxUploadSize  types.Int64          `tfsdk:"max_upload_size"`
	VersionPolicy  types.String         `tfsdk:"version_policy"`
	Distribution   types.String         `tfsdk:"distribution"`
	Quota          *quotaModel          `tfsdk:"quota"`
	ExportTargets  []exportTargetModel  `tfsdk:"export_targets"`
	Replication    *replicationModel    `tfsdk:"replication"`
	Replica        *replicaModel        `tfsdk:"replica"`
}

// replicationModel publishes a local repository's changes to peer sites, this site being its home.
type replicationModel struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Peers   types.Set  `tfsdk:"peers"`
}

// replicaModel makes a local repository a read-only replica of a repository at a peer site, its home.
type replicaModel struct {
	Peer       types.String `tfsdk:"peer"`
	Repository types.String `tfsdk:"repository"`
	Include    types.List   `tfsdk:"include"`
	Exclude    types.List   `tfsdk:"exclude"`
}

type overwriteRuleModel struct {
	Pattern types.String `tfsdk:"pattern"`
	Allow   types.Bool   `tfsdk:"allow"`
}

type quotaModel struct {
	SoftBytes     types.Int64 `tfsdk:"soft_bytes"`
	HardBytes     types.Int64 `tfsdk:"hard_bytes"`
	SoftArtifacts types.Int64 `tfsdk:"soft_artifacts"`
	HardArtifacts types.Int64 `tfsdk:"hard_artifacts"`
}

type exportTargetModel struct {
	Name        types.String            `tfsdk:"name"`
	Type        types.String            `tfsdk:"type"`
	Account     types.String            `tfsdk:"account"`
	Container   types.String            `tfsdk:"container"`
	Bucket      types.String            `tfsdk:"bucket"`
	Region      types.String            `tfsdk:"region"`
	Prefix      types.String            `tfsdk:"prefix"`
	Endpoint    types.String            `tfsdk:"endpoint"`
	Deletes     types.Bool              `tfsdk:"deletes"`
	Credentials *exportCredentialsModel `tfsdk:"credentials"`
}

type exportCredentialsModel struct {
	AccountKey      types.String `tfsdk:"account_key"`
	SASToken        types.String `tfsdk:"sas_token"`
	AccessKeyID     types.String `tfsdk:"access_key_id"`
	SecretAccessKey types.String `tfsdk:"secret_access_key"`
	RoleARN         types.String `tfsdk:"role_arn"`
	ExternalID      types.String `tfsdk:"external_id"`
}

type remoteModel struct {
	URL           types.String    `tfsdk:"url"`
	Username      types.String    `tfsdk:"username"`
	Password      types.String    `tfsdk:"password"`
	Offline       types.Bool      `tfsdk:"offline"`
	MetadataTTL   types.String    `tfsdk:"metadata_ttl"`
	Timeout       types.String    `tfsdk:"timeout"`
	RateLimitWait types.String    `tfsdk:"rate_limit_wait"`
	Include       types.List      `tfsdk:"include"`
	Exclude       types.List      `tfsdk:"exclude"`
	Distribution  types.String    `tfsdk:"distribution"`
	FileHosts     types.List      `tfsdk:"file_hosts"`
	SumdbKeys     types.List      `tfsdk:"sumdb_keys"`
	CloudAuth     *cloudAuthModel `tfsdk:"cloud_auth"`
}

type cloudAuthModel struct {
	Type       types.String `tfsdk:"type"`
	Region     types.String `tfsdk:"region"`
	RoleARN    types.String `tfsdk:"role_arn"`
	ExternalID types.String `tfsdk:"external_id"`
	TenantID   types.String `tfsdk:"tenant_id"`
}

type virtualModel struct {
	Members       types.List   `tfsdk:"members"`
	DefaultDeploy types.String `tfsdk:"default_deploy"`
}

type vulnPolicyModel struct {
	Mode          types.String `tfsdk:"mode"`
	Severities    types.List   `tfsdk:"severities"`
	FixedOnly     types.Bool   `tfsdk:"fixed_only"`
	AllowLicenses types.List   `tfsdk:"allow_licenses"`
	DenyLicenses  types.List   `tfsdk:"deny_licenses"`
	MinAge        types.String `tfsdk:"min_age"`
}

type cleanupPolicyModel struct {
	Enabled  types.Bool          `tfsdk:"enabled"`
	Schedule *cleanupSchedule    `tfsdk:"schedule"`
	Rules    []cleanupRuleModel  `tfsdk:"rules"`
	Default  *cleanupRuleModel   `tfsdk:"default"`
	Trash    *cleanupTrashConfig `tfsdk:"trash"`
}

type cleanupSchedule struct {
	At    types.String `tfsdk:"at"`
	Every types.String `tfsdk:"every"`
}

type cleanupTrashConfig struct {
	Enabled   types.Bool   `tfsdk:"enabled"`
	Retention types.String `tfsdk:"retention"`
}

type cleanupRuleModel struct {
	Name              types.String `tfsdk:"name"`
	Paths             types.List   `tfsdk:"paths"`
	Action            types.String `tfsdk:"action"`
	OlderThan         types.String `tfsdk:"older_than"`
	NotDownloadedFor  types.String `tfsdk:"not_downloaded_for"`
	KeepLatest        types.Int64  `tfsdk:"keep_latest"`
	MaxSize           types.String `tfsdk:"max_size"`
	PrereleaseOnly    types.Bool   `tfsdk:"prerelease_only"`
	AllowDeleteLatest types.Bool   `tfsdk:"allow_delete_latest"`
}

// toAPI builds the request body. prior is the state before an update (nil on create): a write-only secret
// removed from the configuration is cleared ("") rather than kept.
func (m *repositoryModel) toAPI(ctx context.Context, prior *repositoryModel, diags *diag.Diagnostics) *apimodel.Repository {
	r := &apimodel.Repository{
		Name:          m.Name.ValueString(),
		Format:        m.Format.ValueString(),
		Kind:          apimodel.RepositoryKind(m.Type.ValueString()),
		Description:   ptrTo(m.Description.ValueString()),
		AnonymousRead: ptrTo(m.AnonymousRead.ValueBool()),
	}
	if l := m.Local; l != nil {
		out := ensure(&r.Local)
		out.AllowOverwrite = boolPtr(l.AllowOverwrite)
		out.MaxUploadSize = int64Ptr(l.MaxUploadSize)
		if v := strPtr(l.VersionPolicy); v != nil {
			out.VersionPolicy = ptrTo(apimodel.RepositoryLocalVersionPolicy(*v))
		}
		out.Distribution = strPtr(l.Distribution)
		if l.OverwriteRules != nil {
			rules := make([]apimodel.OverwriteRule, len(l.OverwriteRules))
			for i, o := range l.OverwriteRules {
				rules[i] = apimodel.OverwriteRule{Pattern: o.Pattern.ValueString(), Allow: o.Allow.ValueBool()}
			}
			out.OverwriteRules = &rules
		}
		if q := l.Quota; q != nil {
			out.Quota = &apimodel.Quota{SoftBytes: int64Ptr(q.SoftBytes), HardBytes: int64Ptr(q.HardBytes),
				SoftArtifacts: int64Ptr(q.SoftArtifacts), HardArtifacts: int64Ptr(q.HardArtifacts)}
		}
		if l.ExportTargets != nil {
			var priorTargets []exportTargetModel
			if prior != nil && prior.Local != nil {
				priorTargets = prior.Local.ExportTargets
			}
			targets := make([]apimodel.ExportTarget, len(l.ExportTargets))
			for i, t := range l.ExportTargets {
				targets[i] = t.toAPI(findExportTarget(priorTargets, t.Name.ValueString()))
			}
			out.ExportTargets = &targets
		}
		if rp := l.Replication; rp != nil {
			o := ensure(&out.Replication)
			o.Enabled = boolPtr(rp.Enabled)
			o.Peers = stringsOf(ctx, rp.Peers, diags)
		}
		if rc := l.Replica; rc != nil {
			o := ensure(&out.Replica)
			o.Peer = rc.Peer.ValueString()
			o.Repository = strPtr(rc.Repository)
			o.Include = stringsOf(ctx, rc.Include, diags)
			o.Exclude = stringsOf(ctx, rc.Exclude, diags)
		}
	}
	if rm := m.Remote; rm != nil {
		out := ensure(&r.Remote)
		out.Url = rm.URL.ValueString()
		out.Username = strPtr(rm.Username)
		out.Password = writeOnly(rm.Password, prior != nil && prior.Remote != nil && !prior.Remote.Password.IsNull())
		out.Offline = boolPtr(rm.Offline)
		out.MetadataTTL = strPtr(rm.MetadataTTL)
		out.Timeout = strPtr(rm.Timeout)
		out.RateLimitWait = strPtr(rm.RateLimitWait)
		out.Include = stringsOf(ctx, rm.Include, diags)
		out.Exclude = stringsOf(ctx, rm.Exclude, diags)
		out.Distribution = strPtr(rm.Distribution)
		out.FileHosts = stringsOf(ctx, rm.FileHosts, diags)
		out.SumdbKeys = stringsOf(ctx, rm.SumdbKeys, diags)
		if ca := rm.CloudAuth; ca != nil {
			c := ensure(&out.CloudAuth)
			c.Type = apimodel.RepositoryRemoteCloudAuthType(ca.Type.ValueString())
			c.Region = strPtr(ca.Region)
			c.RoleARN = strPtr(ca.RoleARN)
			c.ExternalID = strPtr(ca.ExternalID)
			c.TenantID = strPtr(ca.TenantID)
		}
	}
	if v := m.Virtual; v != nil {
		out := ensure(&r.Virtual)
		out.Members = stringsOf(ctx, v.Members, diags)
		if out.Members == nil {
			out.Members = &[]string{}
		}
		out.DefaultDeploy = strPtr(v.DefaultDeploy)
	}
	if v := m.Vulnerabilities; v != nil {
		r.Vulnerabilities = v.toAPI(ctx, diags)
	}
	if c := m.Cleanup; c != nil {
		out := &apimodel.CleanupPolicy{Enabled: boolPtr(c.Enabled)}
		if s := c.Schedule; s != nil {
			sc := ensure(&out.Schedule)
			sc.At = strPtr(s.At)
			sc.Every = strPtr(s.Every)
		}
		if c.Rules != nil {
			rules := make([]apimodel.CleanupRule, len(c.Rules))
			for i := range c.Rules {
				rules[i] = c.Rules[i].toAPI(ctx, diags)
			}
			out.Rules = &rules
		}
		if c.Default != nil {
			out.Default = ptrTo(c.Default.toAPI(ctx, diags))
		}
		if t := c.Trash; t != nil {
			tr := ensure(&out.Trash)
			tr.Enabled = boolPtr(t.Enabled)
			tr.Retention = strPtr(t.Retention)
		}
		r.Cleanup = out
	}
	return r
}

// storedSecret is the state value of a secret the server never returns: the prior (configured) value while the
// server reports one stored (set), null when it reports none, so a secret cleared elsewhere is planned again.
func storedSecret(prior types.String, set *bool) types.String {
	if prior.IsUnknown() || (set != nil && !*set) {
		return types.StringNull()
	}
	return prior
}

// writeOnly is the request value of a write-only secret: the configured value; "" (clear it) when the
// configuration removed it; nil (keep what the server has) when it was never set here, such as after an import.
func writeOnly(v types.String, wasSet bool) *string {
	if !v.IsNull() && !v.IsUnknown() {
		return ptrTo(v.ValueString())
	}
	if wasSet {
		return ptrTo("")
	}
	return nil
}

func findExportTarget(ts []exportTargetModel, name string) *exportTargetModel {
	for i := range ts {
		if ts[i].Name.ValueString() == name {
			return &ts[i]
		}
	}
	return nil
}

func (t exportTargetModel) toAPI(prior *exportTargetModel) apimodel.ExportTarget {
	out := apimodel.ExportTarget{
		Name:      t.Name.ValueString(),
		Type:      apimodel.ExportTargetType(t.Type.ValueString()),
		Account:   strPtr(t.Account),
		Container: strPtr(t.Container),
		Bucket:    strPtr(t.Bucket),
		Region:    strPtr(t.Region),
		Prefix:    strPtr(t.Prefix),
		Endpoint:  strPtr(t.Endpoint),
		Deletes:   boolPtr(t.Deletes),
	}
	var pc *exportCredentialsModel
	if prior != nil {
		pc = prior.Credentials
	}
	had := func(f func(*exportCredentialsModel) types.String) bool { return pc != nil && !f(pc).IsNull() }
	c := t.Credentials
	if c == nil {
		c = &exportCredentialsModel{}
		if pc == nil {
			return out
		}
	}
	cr := ensure(&out.Credentials)
	cr.AccountKey = writeOnly(c.AccountKey, had(func(m *exportCredentialsModel) types.String { return m.AccountKey }))
	cr.SasToken = writeOnly(c.SASToken, had(func(m *exportCredentialsModel) types.String { return m.SASToken }))
	cr.SecretAccessKey = writeOnly(c.SecretAccessKey, had(func(m *exportCredentialsModel) types.String { return m.SecretAccessKey }))
	cr.AccessKeyID = strPtr(c.AccessKeyID)
	cr.RoleARN = strPtr(c.RoleARN)
	cr.ExternalID = strPtr(c.ExternalID)
	return out
}

func (v *vulnPolicyModel) toAPI(ctx context.Context, diags *diag.Diagnostics) *apimodel.VulnPolicy {
	out := &apimodel.VulnPolicy{FixedOnly: boolPtr(v.FixedOnly), MinAge: strPtr(v.MinAge)}
	if m := strPtr(v.Mode); m != nil {
		out.Mode = ptrTo(apimodel.VulnPolicyMode(*m))
	}
	if s := stringsOf(ctx, v.Severities, diags); s != nil {
		sev := make([]apimodel.Severity, len(*s))
		for i, x := range *s {
			sev[i] = apimodel.Severity(x)
		}
		out.Severities = &sev
	}
	allow, deny := stringsOf(ctx, v.AllowLicenses, diags), stringsOf(ctx, v.DenyLicenses, diags)
	if allow != nil || deny != nil {
		l := ensure(&out.Licenses)
		l.Allow, l.Deny = allow, deny
	}
	return out
}

func (c *cleanupRuleModel) toAPI(ctx context.Context, diags *diag.Diagnostics) apimodel.CleanupRule {
	out := apimodel.CleanupRule{
		Action:            apimodel.CleanupRuleAction(c.Action.ValueString()),
		Name:              strPtr(c.Name),
		Paths:             stringsOf(ctx, c.Paths, diags),
		OlderThan:         strPtr(c.OlderThan),
		NotDownloadedFor:  strPtr(c.NotDownloadedFor),
		PrereleaseOnly:    boolPtr(c.PrereleaseOnly),
		AllowDeleteLatest: boolPtr(c.AllowDeleteLatest),
	}
	if n := int64Ptr(c.KeepLatest); n != nil {
		out.KeepLatest = ptrTo(int(*n))
	}
	if s := strPtr(c.MaxSize); s != nil {
		var ms apimodel.CleanupRule_MaxSize
		if err := ms.FromCleanupRuleMaxSize1(*s); err != nil {
			diags.AddError("Invalid max_size", err.Error())
		}
		out.MaxSize = &ms
	}
	return out
}

// fromAPI maps the server's repository back, keeping prior values that mean the same (see convert.go). prior is
// nil on import.
func repositoryFromAPI(r *apimodel.Repository, prior *repositoryModel) repositoryModel {
	if prior == nil {
		prior = &repositoryModel{}
	}
	m := repositoryModel{
		ID:            types.StringValue(r.Name),
		Name:          types.StringValue(r.Name),
		Format:        types.StringValue(r.Format),
		Type:          types.StringValue(string(r.Kind)),
		Description:   optString(prior.Description, r.Description, nil),
		AnonymousRead: optBool(prior.AnonymousRead, r.AnonymousRead),
	}
	if l := r.Local; l != nil {
		p := prior.Local
		if p == nil {
			p = &localModel{}
		}
		out := &localModel{
			AllowOverwrite: optBool(p.AllowOverwrite, l.AllowOverwrite),
			MaxUploadSize:  optInt64(p.MaxUploadSize, l.MaxUploadSize),
			Distribution:   optString(p.Distribution, l.Distribution, nil),
		}
		if l.VersionPolicy != nil {
			out.VersionPolicy = optString(p.VersionPolicy, ptrTo(string(*l.VersionPolicy)), nil)
		} else {
			out.VersionPolicy = optString(p.VersionPolicy, nil, nil)
		}
		if l.OverwriteRules != nil && len(*l.OverwriteRules) > 0 {
			for _, o := range *l.OverwriteRules {
				out.OverwriteRules = append(out.OverwriteRules, overwriteRuleModel{
					Pattern: types.StringValue(o.Pattern), Allow: types.BoolValue(o.Allow)})
			}
		} else if p.OverwriteRules != nil {
			out.OverwriteRules = []overwriteRuleModel{}
		}
		if q := l.Quota; q != nil {
			pq := p.Quota
			if pq == nil {
				pq = &quotaModel{}
			}
			out.Quota = &quotaModel{
				SoftBytes:     optInt64(pq.SoftBytes, q.SoftBytes),
				HardBytes:     optInt64(pq.HardBytes, q.HardBytes),
				SoftArtifacts: optInt64(pq.SoftArtifacts, q.SoftArtifacts),
				HardArtifacts: optInt64(pq.HardArtifacts, q.HardArtifacts),
			}
		} else if p.Quota != nil {
			out.Quota = &quotaModel{SoftBytes: p.Quota.SoftBytes, HardBytes: p.Quota.HardBytes,
				SoftArtifacts: p.Quota.SoftArtifacts, HardArtifacts: p.Quota.HardArtifacts}
			// The server drops an all-zero quota: it reads back as the zeros configured.
			if !allZero(out.Quota) {
				out.Quota = nil
			}
		}
		if l.ExportTargets != nil && len(*l.ExportTargets) > 0 {
			for _, t := range *l.ExportTargets {
				out.ExportTargets = append(out.ExportTargets, exportTargetFromAPI(t, findExportTarget(p.ExportTargets, t.Name)))
			}
		} else if p.ExportTargets != nil {
			out.ExportTargets = []exportTargetModel{}
		}
		if rp := l.Replication; rp != nil {
			pr := p.Replication
			if pr == nil {
				pr = &replicationModel{}
			}
			o := &replicationModel{Enabled: optBool(pr.Enabled, rp.Enabled), Peers: optSet(pr.Peers, rp.Peers)}
			// Replication the server reports off with no peers is no setting, unless the configuration has the block.
			if p.Replication != nil || !o.Enabled.IsNull() || !o.Peers.IsNull() {
				out.Replication = o
			}
		}
		if rc := l.Replica; rc != nil {
			pr := p.Replica
			if pr == nil {
				pr = &replicaModel{}
			}
			out.Replica = &replicaModel{
				Peer:       types.StringValue(rc.Peer),
				Repository: optString(pr.Repository, rc.Repository, nil),
				Include:    optList(pr.Include, rc.Include),
				Exclude:    optList(pr.Exclude, rc.Exclude),
			}
		}
		if prior.Local != nil || !out.isZero() {
			m.Local = out
		}
	}
	if rm := r.Remote; rm != nil {
		p := prior.Remote
		if p == nil {
			p = &remoteModel{}
		}
		out := &remoteModel{
			URL:           types.StringValue(rm.Url),
			Username:      optString(p.Username, rm.Username, nil),
			Password:      storedSecret(p.Password, rm.PasswordSet),
			Offline:       optBool(p.Offline, rm.Offline),
			MetadataTTL:   optString(p.MetadataTTL, rm.MetadataTTL, sameDuration),
			Timeout:       optString(p.Timeout, rm.Timeout, sameDuration),
			RateLimitWait: optString(p.RateLimitWait, rm.RateLimitWait, sameDuration),
			Include:       optList(p.Include, rm.Include),
			Exclude:       optList(p.Exclude, rm.Exclude),
			Distribution:  optString(p.Distribution, rm.Distribution, nil),
			FileHosts:     optList(p.FileHosts, rm.FileHosts),
			SumdbKeys:     optList(p.SumdbKeys, rm.SumdbKeys),
		}
		if ca := rm.CloudAuth; ca != nil {
			pc := p.CloudAuth
			if pc == nil {
				pc = &cloudAuthModel{}
			}
			out.CloudAuth = &cloudAuthModel{
				Type:       types.StringValue(string(ca.Type)),
				Region:     optString(pc.Region, ca.Region, nil),
				RoleARN:    optString(pc.RoleARN, ca.RoleARN, nil),
				ExternalID: optString(pc.ExternalID, ca.ExternalID, nil),
				TenantID:   optString(pc.TenantID, ca.TenantID, nil),
			}
		}
		m.Remote = out
	}
	if v := r.Virtual; v != nil {
		p := prior.Virtual
		if p == nil {
			p = &virtualModel{}
		}
		members := v.Members
		if members == nil {
			members = &[]string{}
		}
		out := &virtualModel{Members: listOf(*members), DefaultDeploy: optString(p.DefaultDeploy, v.DefaultDeploy, nil)}
		if len(*members) == 0 && p.Members.IsNull() {
			out.Members = types.ListNull(types.StringType)
		}
		if prior.Virtual != nil || !out.Members.IsNull() || !out.DefaultDeploy.IsNull() {
			m.Virtual = out
		}
	}
	if v := r.Vulnerabilities; v != nil {
		m.Vulnerabilities = vulnPolicyFromAPI(v, prior.Vulnerabilities)
	}
	if c := r.Cleanup; c != nil {
		m.Cleanup = cleanupFromAPI(c, prior.Cleanup)
	}
	return m
}

func allZero(q *quotaModel) bool {
	for _, v := range []types.Int64{q.SoftBytes, q.HardBytes, q.SoftArtifacts, q.HardArtifacts} {
		if !v.IsNull() && v.ValueInt64() != 0 {
			return false
		}
	}
	return true
}

func (l *localModel) isZero() bool {
	return l.AllowOverwrite.IsNull() && l.MaxUploadSize.IsNull() && l.VersionPolicy.IsNull() &&
		l.Distribution.IsNull() && l.OverwriteRules == nil && l.Quota == nil && l.ExportTargets == nil &&
		l.Replication == nil && l.Replica == nil
}

func exportTargetFromAPI(t apimodel.ExportTarget, prior *exportTargetModel) exportTargetModel {
	if prior == nil {
		prior = &exportTargetModel{}
	}
	out := exportTargetModel{
		Name:      types.StringValue(t.Name),
		Type:      types.StringValue(string(t.Type)),
		Account:   optString(prior.Account, t.Account, nil),
		Container: optString(prior.Container, t.Container, nil),
		Bucket:    optString(prior.Bucket, t.Bucket, nil),
		Region:    optString(prior.Region, t.Region, nil),
		Prefix:    optString(prior.Prefix, t.Prefix, sameTrailingSlash),
		Endpoint:  optString(prior.Endpoint, t.Endpoint, nil),
		Deletes:   optBool(prior.Deletes, t.Deletes),
	}
	pc := prior.Credentials
	if pc == nil {
		pc = &exportCredentialsModel{}
	}
	if c := t.Credentials; c != nil || prior.Credentials != nil {
		if c == nil {
			// No credentials at all: no secret is stored.
			c = ensure(&t.Credentials)
			c.AccountKeySet, c.SasTokenSet, c.SecretAccessKeySet = ptrTo(false), ptrTo(false), ptrTo(false)
		}
		cred := &exportCredentialsModel{
			AccountKey:      storedSecret(pc.AccountKey, c.AccountKeySet),
			SASToken:        storedSecret(pc.SASToken, c.SasTokenSet),
			SecretAccessKey: storedSecret(pc.SecretAccessKey, c.SecretAccessKeySet),
			AccessKeyID:     optString(pc.AccessKeyID, c.AccessKeyID, nil),
			RoleARN:         optString(pc.RoleARN, c.RoleARN, nil),
			ExternalID:      optString(pc.ExternalID, c.ExternalID, nil),
		}
		if prior.Credentials != nil || !cred.AccessKeyID.IsNull() || !cred.RoleARN.IsNull() || !cred.ExternalID.IsNull() {
			out.Credentials = cred
		}
	}
	return out
}

// sameTrailingSlash: the server adds a trailing slash to an export prefix.
func sameTrailingSlash(a, b string) bool { return a+"/" == b || a == b+"/" }

func vulnPolicyFromAPI(v *apimodel.VulnPolicy, prior *vulnPolicyModel) *vulnPolicyModel {
	p := prior
	if p == nil {
		p = &vulnPolicyModel{}
	}
	var mode *string
	if v.Mode != nil {
		mode = ptrTo(string(*v.Mode))
	}
	out := &vulnPolicyModel{
		Mode:      optString(p.Mode, mode, nil),
		FixedOnly: types.BoolNull(),
		MinAge:    optString(p.MinAge, v.MinAge, sameDuration),
	}
	if v.FixedOnly != nil {
		out.FixedOnly = types.BoolValue(*v.FixedOnly)
	}
	if v.Severities != nil {
		sev := make([]string, len(*v.Severities))
		for i, s := range *v.Severities {
			sev[i] = string(s)
		}
		// An empty list (count no severity) is a setting of its own; nil inherits.
		out.Severities = listOf(sev)
		if len(sev) == 0 && p.Severities.IsNull() {
			out.Severities = types.ListNull(types.StringType)
		}
	} else {
		out.Severities = types.ListNull(types.StringType)
	}
	var allow, deny *[]string
	if v.Licenses != nil {
		allow, deny = v.Licenses.Allow, v.Licenses.Deny
	}
	out.AllowLicenses = optList(p.AllowLicenses, allow)
	out.DenyLicenses = optList(p.DenyLicenses, deny)
	return out
}

func cleanupFromAPI(c *apimodel.CleanupPolicy, prior *cleanupPolicyModel) *cleanupPolicyModel {
	p := prior
	if p == nil {
		p = &cleanupPolicyModel{}
	}
	out := &cleanupPolicyModel{Enabled: optBool(p.Enabled, c.Enabled)}
	if s := c.Schedule; s != nil {
		ps := p.Schedule
		if ps == nil {
			ps = &cleanupSchedule{}
		}
		out.Schedule = &cleanupSchedule{At: optString(ps.At, s.At, nil), Every: optString(ps.Every, s.Every, sameDuration)}
		if p.Schedule == nil && out.Schedule.At.IsNull() && out.Schedule.Every.IsNull() {
			out.Schedule = nil
		}
	}
	if c.Rules != nil && len(*c.Rules) > 0 {
		for i, r := range *c.Rules {
			var pr *cleanupRuleModel
			if i < len(p.Rules) {
				pr = &p.Rules[i]
			}
			out.Rules = append(out.Rules, cleanupRuleFromAPI(r, pr))
		}
	} else if p.Rules != nil {
		out.Rules = []cleanupRuleModel{}
	}
	if c.Default != nil {
		r := cleanupRuleFromAPI(*c.Default, p.Default)
		out.Default = &r
	}
	if t := c.Trash; t != nil {
		pt := p.Trash
		if pt == nil {
			pt = &cleanupTrashConfig{}
		}
		out.Trash = &cleanupTrashConfig{Enabled: optBool(pt.Enabled, t.Enabled), Retention: optString(pt.Retention, t.Retention, sameDuration)}
		if p.Trash == nil && out.Trash.Enabled.IsNull() && out.Trash.Retention.IsNull() {
			out.Trash = nil
		}
	}
	return out
}

func cleanupRuleFromAPI(r apimodel.CleanupRule, prior *cleanupRuleModel) cleanupRuleModel {
	if prior == nil {
		prior = &cleanupRuleModel{}
	}
	var keep *int64
	if r.KeepLatest != nil {
		keep = ptrTo(int64(*r.KeepLatest))
	}
	var maxSize *string
	if r.MaxSize != nil {
		if s, err := r.MaxSize.AsCleanupRuleMaxSize1(); err == nil {
			maxSize = &s
		} else if n, err := r.MaxSize.AsCleanupRuleMaxSize0(); err == nil {
			maxSize = ptrTo(formatInt(int64(n)))
		}
	}
	return cleanupRuleModel{
		Name:              optString(prior.Name, r.Name, nil),
		Paths:             optList(prior.Paths, r.Paths),
		Action:            types.StringValue(string(r.Action)),
		OlderThan:         optString(prior.OlderThan, r.OlderThan, sameDuration),
		NotDownloadedFor:  optString(prior.NotDownloadedFor, r.NotDownloadedFor, sameDuration),
		KeepLatest:        optInt64(prior.KeepLatest, keep),
		MaxSize:           optString(prior.MaxSize, maxSize, sameByteSize),
		PrereleaseOnly:    optBool(prior.PrereleaseOnly, r.PrereleaseOnly),
		AllowDeleteLatest: optBool(prior.AllowDeleteLatest, r.AllowDeleteLatest),
	}
}
