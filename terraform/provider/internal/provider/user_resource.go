// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var _ resource.ResourceWithImportState = (*userResource)(nil)

type userResource struct{ base }

// NewUserResource is the stashyard_user resource.
func NewUserResource() resource.Resource { return &userResource{} }

type userModel struct {
	ID          types.String `tfsdk:"id"`
	Username    types.String `tfsdk:"username"`
	DisplayName types.String `tfsdk:"display_name"`
	Email       types.String `tfsdk:"email"`
	Password    types.String `tfsdk:"password"`
	Admin       types.Bool   `tfsdk:"admin"`
	Disabled    types.Bool   `tfsdk:"disabled"`
	Kind        types.String `tfsdk:"kind"`
	OwnerGroup  types.String `tfsdk:"owner_group"`
	Source      types.String `tfsdk:"source"`
	Groups      types.Set    `tfsdk:"groups"`
	PasswordSet types.Bool   `tfsdk:"password_set"`
	RevokeKeys  types.Bool   `tfsdk:"revoke_api_keys"`
}

func (r *userResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func (r *userResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A local user, or a service account (`kind = \"service\"`) owned by a group. Users who sign in " +
			"with SSO or LDAP are created by their first sign-in; import them to manage their admin or disabled flag. " +
			"Group membership is managed on `stashyard_group`. Needs an admin.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{MarkdownDescription: "The username.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"username": schema.StringAttribute{MarkdownDescription: "Username, in lower case. Changing it replaces the user.", Required: true, PlanModifiers: replace,
				Validators: usernameValidators()},
			"display_name": profileAttr("Display name."),
			"email":        profileAttr("Email address."),
			"password": schema.StringAttribute{MarkdownDescription: "Password of a local user, at least 12 characters. " +
				"Sensitive, and stored in the Terraform state. The server never returns it: a change made elsewhere is not " +
				"detected, but a password removed elsewhere is set again. Changing it sets the new password and unlocks the " +
				"account; removing it leaves the current one.", Optional: true, Sensitive: true},
			"admin": schema.BoolAttribute{MarkdownDescription: "Administrator. Default `false`.", Optional: true, Computed: true,
				Default: booldefault.StaticBool(false)},
			"disabled": schema.BoolAttribute{MarkdownDescription: "Disabled: cannot sign in, and their keys stop working. Default `false`.",
				Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"kind": schema.StringAttribute{MarkdownDescription: "`user` (default) or `service` (a service account, which needs `owner_group`). Changing it replaces the user.",
				Optional: true, Computed: true, Default: stringdefault.StaticString("user"), PlanModifiers: replace,
				Validators: []validator.String{stringvalidator.OneOf("user", "service")}},
			"owner_group": schema.StringAttribute{MarkdownDescription: "The group that owns a service account. Changing it replaces the user.",
				Optional: true, PlanModifiers: replace},
			"source": schema.StringAttribute{MarkdownDescription: "`local`, or the SSO provider the user signs in with.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			// Not kept from the state on update: stashyard_group resources in the same apply may change it.
			"groups": schema.SetAttribute{MarkdownDescription: "Groups the user is a member of (managed on `stashyard_group`).",
				Computed: true, ElementType: types.StringType},
			"password_set": schema.BoolAttribute{MarkdownDescription: "Whether the user has a local password.", Computed: true},
			"revoke_api_keys": schema.BoolAttribute{MarkdownDescription: "Whether changing `password` also deletes the " +
				"user's API keys, as a password reset in the portal or API does. Default `false`, so rotating a password " +
				"keeps the keys, including one this provider may be using. A setting of the provider only: changing it " +
				"changes nothing on the server.", Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
		},
	}
}

// profileAttr is a profile field that SSO and LDAP sign-ins also set: when the configuration leaves it out, the
// provider neither changes nor reports it, so an imported SSO user keeps what their sign-in writes.
func profileAttr(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc + " If unset, what the server has, unchanged (SSO and LDAP " +
		"sign-ins set it); `\"\"` clears it.", Optional: true, Computed: true,
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}}
}

func userFromAPI(u *apimodel.User, prior *userModel) userModel {
	if prior == nil {
		prior = &userModel{}
	}
	m := userModel{
		ID:          types.StringValue(deref(u.Username)),
		Username:    types.StringValue(deref(u.Username)),
		DisplayName: types.StringValue(deref(u.DisplayName)),
		Email:       types.StringValue(deref(u.Email)),
		Password:    storedSecret(prior.Password, u.PasswordSet),
		Admin:       types.BoolValue(deref(u.Admin)),
		Disabled:    types.BoolValue(deref(u.Disabled)),
		Kind:        types.StringValue("user"),
		OwnerGroup:  optString(prior.OwnerGroup, u.OwnerGroup, nil),
		Source:      types.StringValue(deref(u.Source)),
		Groups:      setOrEmpty(u.Groups),
		PasswordSet: types.BoolValue(deref(u.PasswordSet)),
		RevokeKeys:  types.BoolValue(prior.RevokeKeys.ValueBool()), // not on the server; false when imported
	}
	if u.Kind != nil {
		m.Kind = types.StringValue(string(*u.Kind))
	}
	return m
}

func (r *userResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := &apimodel.PostApiV1UsersJSONBody{
		Username:    plan.Username.ValueString(),
		DisplayName: strPtr(plan.DisplayName),
		Password:    strPtr(plan.Password),
		Admin:       boolPtr(plan.Admin),
		Kind:        ptrTo(apimodel.PostApiV1UsersJSONBodyKind(plan.Kind.ValueString())),
		OwnerGroup:  strPtr(plan.OwnerGroup),
	}
	if e := strPtr(plan.Email); e != nil {
		in.Email = ptrTo(openapi_types.Email(*e))
	}
	out, err := r.client.CreateUser(ctx, in)
	if err != nil {
		apiError(&resp.Diagnostics, "Creating the user", err)
		return
	}
	// The user exists from here on: in the state before anything else can fail, so a failure below leaves it
	// tainted (replaced by the next apply) instead of unknown to Terraform, where every apply would fail with 409.
	state := userFromAPI(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	// Disabled is not part of the create request.
	if plan.Disabled.ValueBool() && !resp.Diagnostics.HasError() {
		if out, err = r.client.UpdateUser(ctx, plan.Username.ValueString(),
			&apimodel.PatchApiV1UsersNameJSONBody{Disabled: ptrTo(true)}); err != nil {
			apiError(&resp.Diagnostics, "Disabling the user", err)
			return
		}
		state = userFromAPI(out, &plan)
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	}
}

func (r *userResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetUser(ctx, prior.Username.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the user", err)
		return
	}
	state := userFromAPI(out, &prior)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *userResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Only what the configuration sets: the state's display name and email may be from an SSO sign-in.
	var displayName, email types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("display_name"), &displayName)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("email"), &email)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Username.ValueString()
	if !plan.Password.IsNull() && !plan.Password.Equal(prior.Password) {
		if err := r.client.SetPassword(ctx, name, plan.Password.ValueString(), plan.RevokeKeys.ValueBool()); err != nil {
			apiError(&resp.Diagnostics, "Setting the password", err)
			return
		}
	}
	out, err := r.client.UpdateUser(ctx, name, &apimodel.PatchApiV1UsersNameJSONBody{
		DisplayName: strPtr(displayName),
		Email:       strPtr(email),
		Admin:       boolPtr(plan.Admin),
		Disabled:    boolPtr(plan.Disabled),
	})
	if err != nil {
		apiError(&resp.Diagnostics, "Updating the user", err)
		return
	}
	state := userFromAPI(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *userResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteUser(ctx, state.Username.ValueString()); err != nil && !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Deleting the user", err)
	}
}

func (r *userResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("username"), req.ID)...)
}
