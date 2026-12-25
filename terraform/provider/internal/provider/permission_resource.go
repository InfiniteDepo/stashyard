// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"strings"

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
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var (
	_ resource.ResourceWithImportState    = (*permissionResource)(nil)
	_ resource.ResourceWithValidateConfig = (*permissionResource)(nil)
)

type permissionResource struct{ base }

// NewPermissionResource is the stashyard_permission resource.
func NewPermissionResource() resource.Resource { return &permissionResource{} }

type permissionModel struct {
	ID           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Repositories types.Set    `tfsdk:"repositories"`
	Paths        types.Set    `tfsdk:"paths"`
	Builds       types.Set    `tfsdk:"builds"`
	Grants       types.Set    `tfsdk:"grants"`
}

type grantModel struct {
	User     types.String `tfsdk:"user"`
	Group    types.String `tfsdk:"group"`
	Everyone types.Bool   `tfsdk:"everyone"`
	Actions  types.Set    `tfsdk:"actions"`
}

var grantAttrTypes = map[string]attr.Type{
	"user":     types.StringType,
	"group":    types.StringType,
	"everyone": types.BoolType,
	"actions":  types.SetType{ElemType: types.StringType},
}

// managedPermissionFields are the fields of a permission target the provider manages (repository_preserve.go): an
// update keeps every other field, such as one of a newer server, as the server wrote it. A grant is managed whole.
var managedPermissionFields = fieldTree{
	"name": nil, "repositories": nil, "paths": nil, "builds": nil, "grants": nil, "createdAt": nil, "updatedAt": nil,
}

// Actions is the list of permission actions.
var Actions = []string{"read", "annotate", "deploy", "delete", "manage", "scan-exception"}

func (r *permissionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_permission"
}

func (r *permissionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A permission target: which users and groups may do what on a set of repositories and " +
			"paths, and on build names. " +
			"Set `repositories`, `builds` or both; the grants apply to each. Needs an admin. Import with the target name.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{MarkdownDescription: "The target name.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{MarkdownDescription: "Name. Changing it replaces the target.", Required: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"repositories": schema.SetAttribute{MarkdownDescription: "Repository names or patterns, such as `npm-*` or `*`.",
				Optional: true, ElementType: types.StringType, Validators: patternSet},
			"paths": schema.SetAttribute{MarkdownDescription: "Artifact path patterns within the repositories; every path if unset. " +
				"Needs `repositories`.", Optional: true, ElementType: types.StringType, Validators: patternSet},
			"builds": schema.SetAttribute{MarkdownDescription: "Build names or patterns, such as `app-*`, or `**` for every " +
				"build. On a build name `read` allows reading and listing, `deploy` recording, adding to and closing, " +
				"`annotate` promoting, `delete` deleting and `manage` all of them; the artifact permissions apply as well. " +
				"No build if unset.", Optional: true, ElementType: types.StringType, Validators: patternSet},
			"grants": schema.SetNestedAttribute{
				MarkdownDescription: "Grants, each to one user, one group or every signed-in user.",
				Optional:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"user": schema.StringAttribute{MarkdownDescription: "A username, in lower case. Set one of user, group and everyone.", Optional: true,
						Validators: usernameValidators()},
					"group": optStr("A group name. Set one of user, group and everyone."),
					"everyone": optBoolAttr("`true` grants every signed-in user (never anonymous callers). Set one of user, " +
						"group and everyone."),
					"actions": schema.SetAttribute{MarkdownDescription: "Actions: `read`, `annotate`, `deploy`, `delete`, `manage`, `scan-exception`.",
						Required: true, ElementType: types.StringType,
						Validators: []validator.Set{setvalidator.ValueStringsAre(stringvalidator.OneOf(Actions...))}},
				}},
			},
		},
	}
}

// patternSet: the server takes patterns of 1-1024 bytes.
var patternSet = []validator.Set{setvalidator.ValueStringsAre(stringvalidator.LengthBetween(1, 1024))}

func (r *permissionResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m permissionModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(m.validate(ctx)...)
}

// validate checks what the server would refuse, where the configuration is known: a target covers some repository
// or build, paths need repositories, and each grant has exactly one subject. It warns about broad grants to
// everyone.
func (m *permissionModel) validate(ctx context.Context) diag.Diagnostics {
	var diags diag.Diagnostics
	// none: known to hold no pattern (null or an empty set).
	none := func(s types.Set) bool { return s.IsNull() || (!s.IsUnknown() && len(s.Elements()) == 0) }
	some := func(s types.Set) bool { return !s.IsNull() && !s.IsUnknown() && len(s.Elements()) > 0 }
	if none(m.Repositories) && none(m.Builds) {
		diags.AddAttributeError(path.Root("repositories"), "Nothing to grant on",
			"A permission target needs at least one repository or build name or pattern: set repositories, builds or both.")
	}
	if none(m.Repositories) && some(m.Paths) {
		diags.AddAttributeError(path.Root("paths"), "Paths without repositories",
			"paths limit a target's repositories; set repositories as well, or remove paths.")
	}
	if m.Grants.IsNull() || m.Grants.IsUnknown() {
		return diags
	}
	subjectErr := false
	for _, e := range m.Grants.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsNull() || obj.IsUnknown() {
			continue // known at apply
		}
		var g grantModel
		if d := obj.As(ctx, &g, basetypes.ObjectAsOptions{}); d.HasError() {
			diags.Append(d...)
			continue
		}
		set, unknown := 0, false
		for _, v := range []types.String{g.User, g.Group} {
			if v.IsUnknown() {
				unknown = true
			} else if v.ValueString() != "" {
				set++
			}
		}
		if g.Everyone.IsUnknown() {
			unknown = true
		} else if g.Everyone.ValueBool() {
			set++
		}
		if !subjectErr && (set > 1 || (set == 0 && !unknown)) {
			diags.AddAttributeError(path.Root("grants"), "Grant subject",
				"Each grant names exactly one user or group, or sets everyone = true.")
			subjectErr = true
		}
		if g.Everyone.ValueBool() {
			if broad := broadActions(g.Actions); len(broad) > 0 {
				diags.AddAttributeWarning(path.Root("grants"), "Broad grant to everyone",
					"A grant with everyone = true gives every signed-in user "+strings.Join(broad, ", ")+
						" on this target's repositories and build names. Check that this is intended; a group grant "+
						"is usually narrower.")
			}
		}
	}
	return diags
}

// broadActions returns the known actions of a grant that change or remove content: manage, delete and deploy.
func broadActions(actions types.Set) []string {
	if actions.IsNull() || actions.IsUnknown() {
		return nil
	}
	var out []string
	for _, a := range []string{"manage", "delete", "deploy"} {
		for _, e := range actions.Elements() {
			if e.Equal(types.StringValue(a)) {
				out = append(out, a)
				break
			}
		}
	}
	return out
}

func (m *permissionModel) toAPI(ctx context.Context, diags *diag.Diagnostics) *apimodel.PermissionTarget {
	p := &apimodel.PermissionTarget{Name: m.Name.ValueString(), Paths: stringsOf(ctx, m.Paths, diags),
		Repositories: stringsOf(ctx, m.Repositories, diags), Builds: stringsOf(ctx, m.Builds, diags)}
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
			if g.Everyone.ValueBool() {
				e.Everyone = ptrTo(true)
			}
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
		Repositories: optSet(prior.Repositories, p.Repositories),
		Paths:        optSet(prior.Paths, p.Paths),
		Builds:       optSet(prior.Builds, p.Builds),
	}
	// everyone = false stays false where the prior grant of the same user or group set it so; otherwise unset.
	priorEveryone := map[string]types.Bool{}
	if !prior.Grants.IsNull() && !prior.Grants.IsUnknown() {
		var gs []grantModel
		diags.Append(prior.Grants.ElementsAs(context.Background(), &gs, false)...)
		for _, g := range gs {
			priorEveryone[grantKey(g.User.ValueString(), g.Group.ValueString())] = g.Everyone
		}
	}
	var elems []attr.Value
	for _, g := range deref(p.Grants) {
		actions := make([]string, len(g.Actions))
		for i, a := range g.Actions {
			actions[i] = string(a)
		}
		v, d := types.ObjectValue(grantAttrTypes, map[string]attr.Value{
			"user":     optString(types.StringNull(), g.User, nil),
			"group":    optString(types.StringNull(), g.Group, nil),
			"everyone": optBool(priorEveryone[grantKey(deref(g.User), deref(g.Group))], g.Everyone),
			"actions":  setOf(actions),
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

// grantKey names a grant's subject, as the server tells grants apart.
func grantKey(user, group string) string { return "u:" + strings.ToLower(user) + "g:" + group }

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
	// Keep what the provider does not manage (repository_preserve.go).
	cur, err := r.client.GetPermissionDocument(ctx, plan.Name.ValueString())
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the permission target", err)
		return
	}
	body, err := preserveFields(in, cur, managedPermissionFields)
	if err != nil {
		resp.Diagnostics.AddError("Updating the permission target", err.Error())
		return
	}
	out, err := r.client.UpdatePermission(ctx, plan.Name.ValueString(), body)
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
