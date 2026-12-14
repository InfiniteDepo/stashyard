// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var _ resource.ResourceWithImportState = (*permissionResource)(nil)

type permissionResource struct{ base }

// NewPermissionResource is the stashyard_permission resource.
func NewPermissionResource() resource.Resource { return &permissionResource{} }

type permissionModel struct {
	ID           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Repositories types.Set    `tfsdk:"repositories"`
	Paths        types.Set    `tfsdk:"paths"`
	Grants       types.Set    `tfsdk:"grants"`
}

type grantModel struct {
	User    types.String `tfsdk:"user"`
	Group   types.String `tfsdk:"group"`
	Actions types.Set    `tfsdk:"actions"`
}

var grantAttrTypes = map[string]attr.Type{
	"user":    types.StringType,
	"group":   types.StringType,
	"actions": types.SetType{ElemType: types.StringType},
}

// Actions is the list of permission actions.
var Actions = []string{"read", "annotate", "deploy", "delete", "manage", "scan-exception"}

func (r *permissionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_permission"
}

func (r *permissionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A permission target: which users and groups may do what on a set of repositories and paths. " +
			"Needs an admin.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{MarkdownDescription: "The target name.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{MarkdownDescription: "Name. Changing it replaces the target.", Required: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"repositories": schema.SetAttribute{MarkdownDescription: "Repository names or patterns, such as `npm-*` or `*`.",
				Required: true, ElementType: types.StringType},
			"paths": schema.SetAttribute{MarkdownDescription: "Artifact path patterns; every path if unset.",
				Optional: true, ElementType: types.StringType},
			"grants": schema.SetNestedAttribute{
				MarkdownDescription: "Grants, each to a user or a group.",
				Optional:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"user": schema.StringAttribute{MarkdownDescription: "A username, in lower case. Set user or group.", Optional: true,
						Validators: usernameValidators()},
					"group": optStr("A group name. Set user or group."),
					"actions": schema.SetAttribute{MarkdownDescription: "Actions: `read`, `annotate`, `deploy`, `delete`, `manage`, `scan-exception`.",
						Required: true, ElementType: types.StringType,
						Validators: []validator.Set{setvalidator.ValueStringsAre(stringvalidator.OneOf(Actions...))}},
				}},
			},
		},
	}
}

func (m *permissionModel) toAPI(ctx context.Context, diags *diag.Diagnostics) *apimodel.PermissionTarget {
	p := &apimodel.PermissionTarget{Name: m.Name.ValueString(), Paths: stringsOf(ctx, m.Paths, diags)}
	if repos := stringsOf(ctx, m.Repositories, diags); repos != nil {
		p.Repositories = *repos
	}
	grants := ensure(&p.Grants)
	*grants = (*grants)[:0]
	if !m.Grants.IsNull() && !m.Grants.IsUnknown() {
		var gs []grantModel
		diags.Append(m.Grants.ElementsAs(ctx, &gs, false)...)
		for _, g := range gs {
			var actions []apimodel.Action
			for _, a := range deref(stringsOf(ctx, g.Actions, diags)) {
				actions = append(actions, apimodel.Action(a))
			}
			e := grow(grants)
			e.Actions, e.Group, e.User = actions, strPtr(g.Group), strPtr(g.User)
		}
	}
	return p
}

func permissionFromAPI(p *apimodel.PermissionTarget, prior *permissionModel) (permissionModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	if prior == nil {
		prior = &permissionModel{}
	}
	m := permissionModel{
		ID:           types.StringValue(p.Name),
		Name:         types.StringValue(p.Name),
		Repositories: setOf(p.Repositories),
		Paths:        optSet(prior.Paths, p.Paths),
	}
	var elems []attr.Value
	for _, g := range deref(p.Grants) {
		actions := make([]string, len(g.Actions))
		for i, a := range g.Actions {
			actions[i] = string(a)
		}
		v, d := types.ObjectValue(grantAttrTypes, map[string]attr.Value{
			"user":    optString(types.StringNull(), g.User, nil),
			"group":   optString(types.StringNull(), g.Group, nil),
			"actions": setOf(actions),
		})
		diags.Append(d...)
		elems = append(elems, v)
	}
	objType := types.ObjectType{AttrTypes: grantAttrTypes}
	if len(elems) == 0 && (prior.Grants.IsNull() || prior.Grants.IsUnknown()) {
		m.Grants = types.SetNull(objType)
	} else {
		var d diag.Diagnostics
		m.Grants, d = types.SetValue(objType, elems)
		diags.Append(d...)
	}
	return m, diags
}

func (r *permissionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan permissionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	in := plan.toAPI(ctx, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreatePermission(ctx, in)
	if err != nil {
		apiError(&resp.Diagnostics, "Creating the permission target", err)
		return
	}
	state, d := permissionFromAPI(out, &plan)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *permissionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior permissionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetPermission(ctx, prior.Name.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the permission target", err)
		return
	}
	state, d := permissionFromAPI(out, &prior)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *permissionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan permissionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	in := plan.toAPI(ctx, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdatePermission(ctx, plan.Name.ValueString(), in)
	if err != nil {
		apiError(&resp.Diagnostics, "Updating the permission target", err)
		return
	}
	state, d := permissionFromAPI(out, &plan)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *permissionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state permissionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeletePermission(ctx, state.Name.ValueString()); err != nil && !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Deleting the permission target", err)
	}
}

func (r *permissionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}
