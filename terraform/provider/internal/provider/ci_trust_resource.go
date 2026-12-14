// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var _ resource.ResourceWithImportState = (*ciTrustResource)(nil)

type ciTrustResource struct{ base }

// NewCITrustResource is the stashyard_ci_trust resource.
func NewCITrustResource() resource.Resource { return &ciTrustResource{} }

type ciTrustModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Issuer         types.String `tfsdk:"issuer"`
	Audience       types.String `tfsdk:"audience"`
	Claims         types.Map    `tfsdk:"claims"`
	ServiceAccount types.String `tfsdk:"service_account"`
	Repositories   types.Set    `tfsdk:"repositories"`
	ReadOnly       types.Bool   `tfsdk:"read_only"`
	TokenLifetime  types.String `tfsdk:"token_lifetime"`
}

func (r *ciTrustResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ci_trust"
}

func (r *ciTrustResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A keyless CI trust rule: CI jobs whose OIDC token matches it (issuer, audience and claim " +
			"patterns) exchange it for a short-lived key of a service account. Needs an admin.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{MarkdownDescription: "The rule name.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{MarkdownDescription: "Name. Changing it replaces the rule.", Required: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"issuer":   schema.StringAttribute{MarkdownDescription: "The OIDC issuer, such as `https://token.actions.githubusercontent.com`.", Required: true},
			"audience": schema.StringAttribute{MarkdownDescription: "The audience the token must carry.", Required: true},
			"claims": schema.MapAttribute{MarkdownDescription: "Claim glob patterns, all of which must match, such as `{ repository = \"example-org/*\" }`.",
				Required: true, ElementType: types.StringType},
			"service_account": schema.StringAttribute{MarkdownDescription: "The service account whose key the job gets.", Required: true,
				Validators: usernameValidators()},
			"repositories": schema.SetAttribute{MarkdownDescription: "Limit the key to these repositories or patterns.",
				Optional: true, ElementType: types.StringType},
			"read_only": optBoolAttr("Issue read-only keys."),
			"token_lifetime": schema.StringAttribute{MarkdownDescription: "Lifetime of the issued keys, at most 12h. Default `1h`, " +
				"also when it is removed. A Go duration; an equivalent value written differently is no change.",
				Optional: true, Computed: true, Default: stringdefault.StaticString("1h"),
				PlanModifiers: []planmodifier.String{keepEquivalent{eq: sameDuration, what: "the same duration"}}},
		},
	}
}

func (m *ciTrustModel) toAPI(ctx context.Context, diags *diag.Diagnostics) *apimodel.TrustRule {
	t := &apimodel.TrustRule{
		Name:           strPtr(m.Name),
		Issuer:         m.Issuer.ValueString(),
		Audience:       m.Audience.ValueString(),
		Claims:         map[string]string{},
		ServiceAccount: m.ServiceAccount.ValueString(),
		Repositories:   stringsOf(ctx, m.Repositories, diags),
		ReadOnly:       boolPtr(m.ReadOnly),
		TokenLifetime:  strPtr(m.TokenLifetime),
	}
	if !m.Claims.IsNull() && !m.Claims.IsUnknown() {
		diags.Append(m.Claims.ElementsAs(ctx, &t.Claims, false)...)
	}
	return t
}

func ciTrustFromAPI(t *apimodel.TrustRule, name string, prior *ciTrustModel) ciTrustModel {
	if prior == nil {
		prior = &ciTrustModel{}
	}
	claims := map[string]string{}
	for k, v := range t.Claims {
		claims[k] = v
	}
	cm, _ := types.MapValueFrom(context.Background(), types.StringType, claims)
	m := ciTrustModel{
		ID:             types.StringValue(name),
		Name:           types.StringValue(name),
		Issuer:         types.StringValue(t.Issuer),
		Audience:       types.StringValue(t.Audience),
		Claims:         cm,
		ServiceAccount: types.StringValue(t.ServiceAccount),
		Repositories:   optSet(prior.Repositories, t.Repositories),
		ReadOnly:       optBool(prior.ReadOnly, t.ReadOnly),
		TokenLifetime:  optString(prior.TokenLifetime, t.TokenLifetime, sameDuration),
	}
	if prior.TokenLifetime.IsNull() || prior.TokenLifetime.IsUnknown() || m.TokenLifetime.IsNull() {
		// Nothing configured to keep (an import): the server's value as a configuration would write it.
		m.TokenLifetime = types.StringValue(shortDuration(deref(t.TokenLifetime)))
	}
	return m
}

func (r *ciTrustResource) put(ctx context.Context, plan *ciTrustModel, diags *diag.Diagnostics) *ciTrustModel {
	in := plan.toAPI(ctx, diags)
	if diags.HasError() {
		return nil
	}
	out, err := r.client.PutTrustRule(ctx, plan.Name.ValueString(), in)
	if err != nil {
		apiError(diags, "Saving the CI trust rule", err)
		return nil
	}
	state := ciTrustFromAPI(out, plan.Name.ValueString(), plan)
	return &state
}

func (r *ciTrustResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ciTrustModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// PUT creates or replaces: refuse to take over a rule that exists (import it instead).
	if _, err := r.client.GetTrustRule(ctx, plan.Name.ValueString()); err == nil {
		resp.Diagnostics.AddError("CI trust rule exists", "A rule named "+plan.Name.ValueString()+" exists already; import it.")
		return
	} else if !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Checking for the CI trust rule", err)
		return
	}
	if state := r.put(ctx, &plan, &resp.Diagnostics); state != nil {
		resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	}
}

func (r *ciTrustResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior ciTrustModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetTrustRule(ctx, prior.Name.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the CI trust rule", err)
		return
	}
	state := ciTrustFromAPI(out, prior.Name.ValueString(), &prior)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ciTrustResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ciTrustModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state := r.put(ctx, &plan, &resp.Diagnostics); state != nil {
		resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	}
}

func (r *ciTrustResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ciTrustModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteTrustRule(ctx, state.Name.ValueString()); err != nil && !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Deleting the CI trust rule", err)
	}
}

func (r *ciTrustResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}
