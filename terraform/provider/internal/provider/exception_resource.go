// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var (
	_ resource.ResourceWithImportState = (*exceptionResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*exceptionResource)(nil)
)

type exceptionResource struct{ base }

// NewVulnerabilityExceptionResource is the stashyard_vulnerability_exception resource.
func NewVulnerabilityExceptionResource() resource.Resource { return &exceptionResource{} }

type exceptionModel struct {
	ID          types.String `tfsdk:"id"`
	Repository  types.String `tfsdk:"repository"`
	Package     types.String `tfsdk:"package"`
	Versions    types.String `tfsdk:"versions"`
	Digest      types.String `tfsdk:"digest"`
	Advisories  types.Set    `tfsdk:"advisories"`
	Rules       types.Set    `tfsdk:"rules"`
	Reason      types.String `tfsdk:"reason"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
	Ecosystem   types.String `tfsdk:"ecosystem"`
	PackageName types.String `tfsdk:"package_name"`
	Approver    types.String `tfsdk:"approver"`
	Expired     types.Bool   `tfsdk:"expired"`
}

func (r *exceptionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vulnerability_exception"
}

func (r *exceptionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	replaceSet := []planmodifier.Set{setplanmodifier.RequiresReplace()}
	computed := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{MarkdownDescription: desc, Computed: true,
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A vulnerability exception: accepts advisories, or waives rules, for a package (or an " +
			"artifact digest) in a repository or in all of them (`*`, admin), until it expires. Exceptions cannot be " +
			"changed: any change replaces one. Needs `scan-exception` on the repository, or admin for `*`. Import with the id.",
		Attributes: map[string]schema.Attribute{
			"id":         computed("The exception id."),
			"repository": schema.StringAttribute{MarkdownDescription: "A repository, or `*` for all (admin).", Required: true, PlanModifiers: replace},
			"package": schema.StringAttribute{MarkdownDescription: "A package URL without a version, such as `pkg:npm/lodash`. Set package or digest. " +
				"The server normalises the name (`pkg:pypi/Foo_Bar` is `pkg:pypi/foo-bar`); a spelling that means the same is no change.",
				Optional: true, PlanModifiers: []planmodifier.String{keepEquivalent{eq: samePackage, what: "the package's normalised name"},
					stringplanmodifier.RequiresReplace()}},
			"versions": schema.StringAttribute{MarkdownDescription: "A version constraint such as `<4.17.21`; every version if unset.",
				Optional: true, PlanModifiers: replace},
			"digest": schema.StringAttribute{MarkdownDescription: "An artifact digest, instead of a package.", Optional: true, PlanModifiers: replace},
			"advisories": schema.SetAttribute{MarkdownDescription: "Advisory ids or aliases, or `*` for every vulnerability.",
				Optional: true, ElementType: types.StringType, PlanModifiers: replaceSet},
			"rules": schema.SetAttribute{MarkdownDescription: "Waived rules: `license`, `min-age`, `content-scan`, `malicious` (admins only, with the MAL-* advisories listed).",
				Optional: true, ElementType: types.StringType, PlanModifiers: replaceSet,
				Validators: []validator.Set{setvalidator.ValueStringsAre(stringvalidator.OneOf("license", "min-age", "content-scan", "malicious"))}},
			"reason": schema.StringAttribute{MarkdownDescription: "Why it is accepted. Leading and trailing white space is not kept.", Required: true,
				PlanModifiers: []planmodifier.String{keepEquivalent{eq: sameReason, what: "without leading and trailing white space"},
					stringplanmodifier.RequiresReplace()}},
			"expires_at":   schema.StringAttribute{MarkdownDescription: "When it expires, RFC 3339 such as `2027-03-31T00:00:00Z`.", Required: true, PlanModifiers: replace},
			"ecosystem":    computed("The OSV ecosystem of the package."),
			"package_name": computed("The package name."),
			"approver":     computed("Who created it."),
			"expired": schema.BoolAttribute{MarkdownDescription: "Whether it has expired. While `expires_at` is in the past, plans " +
				"warn and change nothing: set a new `expires_at` (which replaces the exception and deletes the expired one), " +
				"or remove the resource.",
				Computed: true, PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()}},
		},
	}
}

func exceptionFromAPI(e *apimodel.VulnException, prior *exceptionModel) exceptionModel {
	if prior == nil {
		prior = &exceptionModel{}
	}
	var rules []string
	for _, x := range deref(e.Rules) {
		rules = append(rules, string(x))
	}
	exp := e.ExpiresAt.UTC().Format(time.RFC3339)
	return exceptionModel{
		ID:          types.StringValue(strconv.FormatInt(deref(e.Id), 10)),
		Repository:  types.StringValue(e.Repository),
		Package:     optString(prior.Package, e.Package, samePackage),
		Versions:    optString(prior.Versions, e.Versions, nil),
		Digest:      optString(prior.Digest, e.Digest, nil),
		Advisories:  optSet(prior.Advisories, e.Advisories),
		Rules:       optSet(prior.Rules, &rules),
		Reason:      optString(prior.Reason, &e.Reason, sameReason),
		ExpiresAt:   optString(prior.ExpiresAt, &exp, sameTime),
		Ecosystem:   types.StringValue(deref(e.Ecosystem)),
		PackageName: types.StringValue(deref(e.Name)),
		Approver:    types.StringValue(deref(e.Approver)),
		Expired:     types.BoolValue(!e.ExpiresAt.After(time.Now())),
	}
}

func (r *exceptionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan exceptionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	exp, err := time.Parse(time.RFC3339, plan.ExpiresAt.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("expires_at"), "Invalid expires_at", "expires_at must be an RFC 3339 time: "+err.Error())
		return
	}
	in := &apimodel.VulnException{
		Repository: plan.Repository.ValueString(),
		Package:    strPtr(plan.Package),
		Versions:   strPtr(plan.Versions),
		Digest:     strPtr(plan.Digest),
		Advisories: stringsOf(ctx, plan.Advisories, &resp.Diagnostics),
		Reason:     plan.Reason.ValueString(),
		ExpiresAt:  exp,
	}
	if rules := stringsOf(ctx, plan.Rules, &resp.Diagnostics); rules != nil {
		rs := make([]apimodel.VulnExceptionRules, len(*rules))
		for i, x := range *rules {
			rs[i] = apimodel.VulnExceptionRules(x)
		}
		in.Rules = &rs
	}
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreateException(ctx, in)
	if err != nil {
		apiError(&resp.Diagnostics, "Creating the vulnerability exception", err)
		return
	}
	state := exceptionFromAPI(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *exceptionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior exceptionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := strconv.ParseInt(prior.ID.ValueString(), 10, 64)
	if err != nil {
		resp.Diagnostics.AddError("Invalid exception id", fmt.Sprintf("%q is not an exception id", prior.ID.ValueString()))
		return
	}
	out, err := r.client.GetException(ctx, id)
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the vulnerability exception", err)
		return
	}
	// An expired exception stays in the state (and on the server) until its expires_at changes: ModifyPlan says so.
	state := exceptionFromAPI(out, &prior)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// ModifyPlan handles an expires_at in the past. A new exception with one is refused, before the server does, with
// what to do. An existing one (one that has expired since it was created, or a new expires_at in the past) gets a
// warning and no change: replacing it would fail, as the server refuses a past expires_at, and an error would fail
// every plan of the workspace. The plan keeps the state's values, which Terraform accepts for attributes the
// configuration also sets; a change that sets or unsets one cannot be planned so, and is refused.
func (r *exceptionResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return // destroy
	}
	var exp types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("expires_at"), &exp)...)
	if resp.Diagnostics.HasError() || exp.IsNull() || exp.IsUnknown() {
		return
	}
	t, err := time.Parse(time.RFC3339, exp.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("expires_at"), "Invalid expires_at", "expires_at must be an RFC 3339 time: "+err.Error())
		return
	}
	if t.After(time.Now()) {
		return
	}
	const todo = "Set expires_at to a future time to accept the risk again (the exception is replaced, and the expired " +
		"one deleted), or remove the resource to delete it."
	if req.State.Raw.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("expires_at"), "Expired vulnerability exception",
			"expires_at is in the past. "+todo)
		return
	}
	var config, state exceptionModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, a := range []struct {
		name          string
		config, state interface{ IsNull() bool }
	}{
		{"package", config.Package, state.Package}, {"versions", config.Versions, state.Versions},
		{"digest", config.Digest, state.Digest}, {"advisories", config.Advisories, state.Advisories},
		{"rules", config.Rules, state.Rules},
	} {
		if a.config.IsNull() != a.state.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root(a.name), "Expired vulnerability exception",
				"This change replaces the exception, which needs an expires_at in the future: "+exp.ValueString()+
					" has passed. "+todo)
			return
		}
	}
	what := "This vulnerability exception expired at " + state.ExpiresAt.ValueString() + " and no longer applies."
	if exp.ValueString() != state.ExpiresAt.ValueString() {
		what = "expires_at " + exp.ValueString() + " is in the past, so this change is not planned."
	}
	resp.Diagnostics.AddAttributeWarning(path.Root("expires_at"), "Expired vulnerability exception",
		what+" "+todo+" Until then, no change to it is planned.")
	resp.Plan.Raw = req.State.Raw.Copy()
}

// Update is never called: every attribute requires replacement.
func (r *exceptionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Exceptions cannot be changed", "Every change to a vulnerability exception replaces it.")
}

func (r *exceptionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state exceptionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, _ := strconv.ParseInt(state.ID.ValueString(), 10, 64)
	if err := r.client.DeleteException(ctx, id); err != nil && !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Deleting the vulnerability exception", err)
	}
}

func (r *exceptionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if _, err := strconv.ParseInt(req.ID, 10, 64); err != nil {
		resp.Diagnostics.AddError("Invalid import id", "Import an exception with its numeric id.")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}
