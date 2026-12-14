// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Cross-site replication of a local repository (docs/replication.md): local.replication on its home,
// local.replica on a read-only replica at another site.
//
// A replica copies the definition fields that shape serving from its home (description, allow_overwrite,
// overwrite_rules, max_upload_size, version_policy, distribution), and the server keeps them on every update of the
// replica: only replication changes them. They are Computed, so that the state shows the home's values without a
// plan to remove them, and a configuration of a replica must leave them out (ValidateConfig), since the server
// would ignore what it sets. On a repository that is not a replica they work as before: a value left out of the
// configuration is null and cleared (homeCopied).
//
// A replica stays one: the server refuses to turn it into an ordinary repository (409; promotion is a later
// release), so removing local.replica replaces the repository. A change of the peer, the repository at the home or
// the filters is made in place: the server starts the replica again from a snapshot of its home.

// peerNameRE is the server's rule for a replication peer's name (PeerNameRE in internal/repo, which
// TestPeerNameRuleIsTheServers keeps it equal to).
var peerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const peerNameRule = "must name a replication peer: 1-63 characters of a-z, 0-9 and '-', starting with a letter or digit"

// repositoryNameRE is the server's rule for a repository name (nameRE in internal/repo).
var repositoryNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// pathPattern checks a replica's include or exclude pattern as the server does: not empty, and every "**" a whole
// path segment (pathmatch.Validate).
type pathPattern struct{}

func (pathPattern) Description(context.Context) string {
	return "a path pattern: not empty, with ** only as a whole path segment"
}

func (v pathPattern) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (pathPattern) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := checkPathPattern(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid path pattern", err.Error())
	}
}

func checkPathPattern(p string) error {
	if p == "" {
		return fmt.Errorf("a path pattern must not be empty")
	}
	for _, seg := range strings.Split(p, "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return fmt.Errorf("pattern %q: ** must be a whole path segment (write \"**/*.jar\", not \"**.jar\")", p)
		}
	}
	return nil
}

func replicationAttribute() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		MarkdownDescription: "Publish the repository's changes to peer sites, this site being its home: the only site " +
			"that accepts writes to it. Cannot be enabled on a replica. The server keeps the block when it is off, so " +
			"`replication = { enabled = false }` and `replication = {}` are the same, and an import reads either.",
		Optional: true,
		Attributes: map[string]schema.Attribute{
			"enabled": schema.BoolAttribute{MarkdownDescription: "Write every change to the replication feed. Default `false`.",
				Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"peers": schema.SetAttribute{MarkdownDescription: "The replication peers whose replication keys may read " +
				"the repository: names of 1-63 characters of `a-z`, `0-9` and `-`. Default: none.", Optional: true,
				Computed: true, Default: setdefault.StaticValue(types.SetValueMust(types.StringType, nil)),
				ElementType: types.StringType,
				Validators: []validator.Set{setvalidator.ValueStringsAre(
					stringvalidator.RegexMatches(peerNameRE, peerNameRule))}},
		},
	}
}

func replicaAttribute() schema.SingleNestedAttribute {
	patterns := func(desc string) schema.ListAttribute {
		return schema.ListAttribute{MarkdownDescription: desc + " `*` within a segment, `**` any number of whole " +
			"segments, `?` one character.", Optional: true, ElementType: types.StringType,
			Validators: []validator.List{listvalidator.ValueStringsAre(pathPattern{})}}
	}
	return schema.SingleNestedAttribute{
		MarkdownDescription: "Make the repository a read-only replica of a repository at a peer site, its home, " +
			"which this site pulls from. Its description, `allow_overwrite`, `overwrite_rules`, `max_upload_size`, " +
			"`version_policy` and `distribution` are copied from the home: leave them out. A change of the peer, " +
			"the repository or the filters is made in place and starts the replica again from a snapshot of its " +
			"home. A replica stays one: removing this block **replaces the repository**, deleting its artifacts.",
		Optional: true,
		Attributes: map[string]schema.Attribute{
			"peer": schema.StringAttribute{MarkdownDescription: "The replication peer, with a URL, that is the " +
				"repository's home.", Required: true,
				Validators: []validator.String{stringvalidator.RegexMatches(peerNameRE, peerNameRule)}},
			"repository": schema.StringAttribute{MarkdownDescription: "The repository's name at the home; default: " +
				"this repository's name.", Optional: true,
				Validators: []validator.String{stringvalidator.RegexMatches(repositoryNameRE, "must be a repository name")}},
			"include": patterns("Only paths matching one of these patterns are replicated (all, without any)."),
			"exclude": patterns("Paths matching one of these patterns are left out."),
		},
	}
}

// replicaPath is local.replica.
var replicaPath = path.Root("local").AtName("replica")

// replicaIn reports whether the plan or state holds a replica (unknown counts as one: it is set, to a value not
// known yet).
func replicaIn(ctx context.Context, get func(context.Context, path.Path, any) diag.Diagnostics, diags *diag.Diagnostics) bool {
	var v types.Object
	diags.Append(get(ctx, replicaPath, &v)...)
	return !v.IsNull()
}

func planReplica(ctx context.Context, p tfsdk.Plan, diags *diag.Diagnostics) bool {
	if p.Raw.IsNull() {
		return false
	}
	return replicaIn(ctx, p.GetAttribute, diags)
}

func stateReplica(ctx context.Context, s tfsdk.State, diags *diag.Diagnostics) bool {
	if s.Raw.IsNull() {
		return false
	}
	return replicaIn(ctx, s.GetAttribute, diags)
}

// replicaStaysOne replaces the repository when local.replica is removed: the server cannot make a replica an
// ordinary repository.
func replicaStaysOne() planmodifier.Object {
	return objectplanmodifier.RequiresReplaceIf(
		func(ctx context.Context, req planmodifier.ObjectRequest, resp *objectplanmodifier.RequiresReplaceIfFuncResponse) {
			resp.RequiresReplace = stateReplica(ctx, req.State, &resp.Diagnostics) && !planReplica(ctx, req.Plan, &resp.Diagnostics)
		},
		"A replica stays one: removing local.replica replaces the repository.",
		"A replica stays one: removing `local.replica` replaces the repository.")
}

// homeCopied plans an attribute a replica copies from its home. Set in the configuration, it is planned as set
// (ValidateConfig refuses that on a replica). Left out, it keeps the state's value (the home's) while the repository
// is and stays a replica, and is null otherwise: cleared on an ordinary repository, as an Optional attribute is.
type homeCopied struct{}

func (homeCopied) Description(context.Context) string {
	return "On a replica, the value copied from the home; otherwise null when not configured."
}

func (m homeCopied) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

// keep reports whether an attribute left out of the configuration keeps its state value.
func (homeCopied) keep(ctx context.Context, plan tfsdk.Plan, state tfsdk.State, diags *diag.Diagnostics) bool {
	return planReplica(ctx, plan, diags) && stateReplica(ctx, state, diags)
}

func (m homeCopied) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}
	resp.PlanValue = types.StringNull()
	if m.keep(ctx, req.Plan, req.State, &resp.Diagnostics) {
		resp.PlanValue = req.StateValue
	}
}

func (m homeCopied) PlanModifyBool(ctx context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}
	resp.PlanValue = types.BoolNull()
	if m.keep(ctx, req.Plan, req.State, &resp.Diagnostics) {
		resp.PlanValue = req.StateValue
	}
}

func (m homeCopied) PlanModifyInt64(ctx context.Context, req planmodifier.Int64Request, resp *planmodifier.Int64Response) {
	if !req.ConfigValue.IsNull() {
		return
	}
	resp.PlanValue = types.Int64Null()
	if m.keep(ctx, req.Plan, req.State, &resp.Diagnostics) {
		resp.PlanValue = req.StateValue
	}
}

func (m homeCopied) PlanModifyList(ctx context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}
	resp.PlanValue = types.ListNull(req.PlanValue.ElementType(ctx))
	if m.keep(ctx, req.Plan, req.State, &resp.Diagnostics) {
		resp.PlanValue = req.StateValue
	}
}

// homeCopiedNote ends the description of an attribute a replica copies from its home.
const homeCopiedNote = " On a replica, copied from its home: leave it out."

// validateReplica refuses what the server would refuse or ignore on a replica.
func validateReplica(m *repositoryModel, diags *diag.Diagnostics) {
	l := m.Local
	if l == nil || l.Replica == nil {
		return
	}
	if rp := l.Replication; rp != nil && !rp.Enabled.IsUnknown() && rp.Enabled.ValueBool() {
		diags.AddAttributeError(path.Root("local").AtName("replication").AtName("enabled"), "Replication on a replica",
			"A replica (local.replica) cannot also be the home of replication (local.replication): only its home site writes it.")
	}
	local := path.Root("local")
	for _, f := range []struct {
		p   path.Path
		set bool
	}{
		{path.Root("description"), !m.Description.IsNull()},
		{local.AtName("allow_overwrite"), !l.AllowOverwrite.IsNull()},
		{local.AtName("overwrite_rules"), l.OverwriteRules != nil},
		{local.AtName("max_upload_size"), !l.MaxUploadSize.IsNull()},
		{local.AtName("version_policy"), !l.VersionPolicy.IsNull()},
		{local.AtName("distribution"), !l.Distribution.IsNull()},
	} {
		if f.set {
			diags.AddAttributeError(f.p, "Copied from the home",
				"A replica copies this from its home, and the server keeps the home's value whatever an update sets: leave it out.")
		}
	}
}

// keepPlannedHomeFields gives a replica's new state, after a create or update, the planned values of the fields it
// copies from its home rather than the server's answer: replication may have copied new values from the home since
// the plan was made (the same apply may change the home), and Terraform refuses a result that differs from the plan.
// They are Computed, so the next refresh reads the server's values without planning a change.
func keepPlannedHomeFields(state, plan *repositoryModel) {
	if plan.Local == nil || plan.Local.Replica == nil || state.Local == nil {
		return
	}
	state.Description = plan.Description
	s, p := state.Local, plan.Local
	s.AllowOverwrite, s.OverwriteRules, s.MaxUploadSize = p.AllowOverwrite, p.OverwriteRules, p.MaxUploadSize
	s.VersionPolicy, s.Distribution = p.VersionPolicy, p.Distribution
}
