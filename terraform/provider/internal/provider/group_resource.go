// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var _ resource.ResourceWithImportState = (*groupResource)(nil)

type groupResource struct{ base }

// NewGroupResource is the stashyard_group resource.
func NewGroupResource() resource.Resource { return &groupResource{} }

type groupModel struct {
	ID                   types.String `tfsdk:"id"`
	Name                 types.String `tfsdk:"name"`
	Description          types.String `tfsdk:"description"`
	ExternalNames        types.Set    `tfsdk:"external_names"`
	Members              types.Set    `tfsdk:"members"`
	SSOMembers           types.Set    `tfsdk:"sso_members"`
	TokenMaxLifetime     types.String `tfsdk:"token_max_lifetime"`
	TokenDefaultLifetime types.String `tfsdk:"token_default_lifetime"`
}

func (r *groupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group"
}

func (r *groupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A group: its members, the SSO groups mapped to it and the API key lifetimes of its members. " +
			"The resource manages the whole member list. Needs an admin.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{MarkdownDescription: "The group name.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{MarkdownDescription: "Name. Changing it replaces the group.", Required: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"description": optStr("Description."),
			"external_names": schema.SetAttribute{MarkdownDescription: "SSO group names or ids mapped to this group.",
				Optional: true, ElementType: types.StringType},
			"members": schema.SetAttribute{MarkdownDescription: "Usernames of the members, in lower case.", Optional: true, ElementType: types.StringType,
				Validators: usernameSetValidators()},
			"sso_members": schema.SetAttribute{MarkdownDescription: "Members through an SSO group mapping.", Computed: true,
				ElementType: types.StringType},
			"token_max_lifetime":     optDuration("Maximum API key lifetime of members; the largest of a user's groups wins over the global value."),
			"token_default_lifetime": optDuration("Lifetime of members' keys created without an expiry."),
		},
	}
}

func (m *groupModel) toAPI(ctx context.Context, diags *diag.Diagnostics) *apimodel.Group {
	g := &apimodel.Group{
		Name:                 m.Name.ValueString(),
		Description:          ptrTo(m.Description.ValueString()),
		ExternalNames:        stringsOf(ctx, m.ExternalNames, diags),
		Members:              stringsOf(ctx, m.Members, diags),
		TokenMaxLifetime:     strPtr(m.TokenMaxLifetime),
		TokenDefaultLifetime: strPtr(m.TokenDefaultLifetime),
	}
	if g.ExternalNames == nil {
		g.ExternalNames = &[]string{}
	}
	if g.Members == nil {
		g.Members = &[]string{}
	}
	return g
}

func groupFromAPI(g *apimodel.Group, prior *groupModel) groupModel {
	if prior == nil {
		prior = &groupModel{}
	}
	return groupModel{
		ID:                   types.StringValue(g.Name),
		Name:                 types.StringValue(g.Name),
		Description:          optString(prior.Description, g.Description, nil),
		ExternalNames:        optSet(prior.ExternalNames, g.ExternalNames),
		Members:              optSet(prior.Members, g.Members),
		SSOMembers:           setOrEmpty(g.SsoMembers),
		TokenMaxLifetime:     optString(prior.TokenMaxLifetime, g.TokenMaxLifetime, sameDuration),
		TokenDefaultLifetime: optString(prior.TokenDefaultLifetime, g.TokenDefaultLifetime, sameDuration),
	}
}

func (r *groupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	in := plan.toAPI(ctx, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreateGroup(ctx, in)
	if err != nil {
		apiError(&resp.Diagnostics, "Creating the group", err)
		return
	}
	state := groupFromAPI(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *groupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetGroup(ctx, prior.Name.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the group", err)
		return
	}
	state := groupFromAPI(out, &prior)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *groupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	in := plan.toAPI(ctx, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateGroup(ctx, plan.Name.ValueString(), in)
	if err != nil {
		apiError(&resp.Diagnostics, "Updating the group", err)
		return
	}
	state := groupFromAPI(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *groupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteGroup(ctx, state.Name.ValueString()); err != nil && !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Deleting the group", err)
	}
}

func (r *groupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}
