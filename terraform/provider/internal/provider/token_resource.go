// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var (
	_ resource.ResourceWithImportState = (*tokenResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*tokenResource)(nil)
)

// tokenResource is stashyard_api_token (a key of the provider's own account) and, with serviceAccount set,
// stashyard_service_account_token (a key of a service account).
type tokenResource struct {
	base
	serviceAccount bool
}

// NewAPITokenResource is the stashyard_api_token resource.
func NewAPITokenResource() resource.Resource { return &tokenResource{} }

// NewServiceAccountTokenResource is the stashyard_service_account_token resource.
func NewServiceAccountTokenResource() resource.Resource { return &tokenResource{serviceAccount: true} }

type tokenModel struct {
	ID             types.String `tfsdk:"id"`
	ServiceAccount types.String `tfsdk:"service_account"`
	Name           types.String `tfsdk:"name"`
	Repositories   types.Set    `tfsdk:"repositories"`
	ReadOnly       types.Bool   `tfsdk:"read_only"`
	ExpiresIn      types.String `tfsdk:"expires_in"`
	NeverExpires   types.Bool   `tfsdk:"never_expires"`
	RotateWhen     types.Map    `tfsdk:"rotate_when"`
	ExpiresAt      types.String `tfsdk:"expires_at"`
	Owner          types.String `tfsdk:"owner"`
	Hint           types.String `tfsdk:"hint"`
	Secret         types.String `tfsdk:"secret"`
}

func (r *tokenResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	if r.serviceAccount {
		resp.TypeName = req.ProviderTypeName + "_service_account_token"
	} else {
		resp.TypeName = req.ProviderTypeName + "_api_token"
	}
}

func (r *tokenResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	desc := "An API key of the account the provider signs in with. "
	importNote := "Import with the key's numeric id."
	if r.serviceAccount {
		desc = "An API key of a service account, which you manage as a member of its owner group (or as an admin). " +
			"Replacing the service account (a new `stashyard_user`) deletes its keys, which Terraform does not see until " +
			"the next refresh: add `lifecycle { replace_triggered_by = [stashyard_user.<name>] }` so the key is replaced " +
			"in the same apply. "
		importNote = "Import with `<service account>/<id>`."
	}
	saAttr := schema.StringAttribute{MarkdownDescription: "The service account the key belongs to. Changing it replaces the key.",
		Required: true, PlanModifiers: replace, Validators: usernameValidators()}
	if !r.serviceAccount {
		saAttr = schema.StringAttribute{MarkdownDescription: "Always empty: the key belongs to the provider's account (`owner`).",
			Computed: true, PlanModifiers: keep}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: desc + "Keys cannot be changed: a change to anything but `rotate_when` replaces the key " +
			"(a new key, then the old one is revoked). A change to `rotate_when` rotates it: same key and lifetime, a new " +
			"secret. The secret is known only when the key is created or rotated and is kept in the state (sensitive). " +
			"An expired key is replaced by the next apply (and revoked), from five minutes after `expires_at` (for clock " +
			"skew); to have a new secret before the key expires, " +
			"change `rotate_when` on a schedule, for example with a `time_rotating` resource (hashicorp/time) whose " +
			"rotation is shorter than `expires_in`. Removing `repositories`, `read_only = true` or `never_expires = true` " +
			"from the configuration replaces the key, which would otherwise keep the restriction (or the missing expiry): " +
			"the new key gets what the server decides (for an imported key, once an apply has updated it, which records what " +
			"the configuration sets). " +
			importNote + " An imported key's `secret` stays empty. If the provider signs in with a limited key (some " +
			"repositories, or read-only), new keys are limited the same way, and the provider cannot rotate or revoke them: " +
			"manage keys with a username and password, or an unlimited key.",
		Attributes: map[string]schema.Attribute{
			"id":              schema.StringAttribute{MarkdownDescription: "The key's id.", Computed: true, PlanModifiers: keep},
			"service_account": saAttr,
			"name":            schema.StringAttribute{MarkdownDescription: "Name.", Required: true, PlanModifiers: replace},
			"repositories": schema.SetAttribute{MarkdownDescription: "Limit the key to these repositories or patterns. If unset, the " +
				"server decides: every repository the owner can reach, or those of the provider's own key when it is limited.",
				Optional: true, Computed: true, ElementType: types.StringType,
				PlanModifiers: []planmodifier.Set{setplanmodifier.UseStateForUnknown(), replaceWhenRemoved{attr: "repositories"},
					setplanmodifier.RequiresReplace()}},
			"read_only": schema.BoolAttribute{MarkdownDescription: "Allow only reads. If unset, the server decides: false, or true " +
				"when the provider's own key is read-only.", Optional: true, Computed: true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown(), replaceWhenRemoved{attr: "read_only"},
					boolplanmodifier.RequiresReplace()}},
			"expires_in": schema.StringAttribute{MarkdownDescription: "Lifetime, such as `90d` or `720h`; the owner's default lifetime if unset. " +
				"Capped by the key policy. The server does not keep it, so setting it on an imported key changes nothing.",
				Optional: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIf(replaceUnlessImported,
					"Changing it replaces the key, except when it is set for the first time after an import.",
					"Changing it replaces the key, except when it is set for the first time after an import.")}},
			"never_expires": schema.BoolAttribute{MarkdownDescription: "A key that does not expire, if the server allows them. If unset, " +
				"whether the key has no expiry.", Optional: true, Computed: true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown(), replaceWhenRemoved{attr: "never_expires"},
					boolplanmodifier.RequiresReplace()}},
			"rotate_when": schema.MapAttribute{MarkdownDescription: "Arbitrary values; a change rotates the key (a new secret), such as `{ quarter = \"2026-Q3\" }` or a `time_rotating` id.",
				Optional: true, ElementType: types.StringType},
			"expires_at": schema.StringAttribute{MarkdownDescription: "When the key expires (RFC 3339), empty if never.", Computed: true, PlanModifiers: keep},
			"owner":      schema.StringAttribute{MarkdownDescription: "The key's owner.", Computed: true, PlanModifiers: keep},
			"hint":       schema.StringAttribute{MarkdownDescription: "The first characters of the secret.", Computed: true, PlanModifiers: keep},
			"secret": schema.StringAttribute{MarkdownDescription: "The secret (`sy_...`), only from create or rotate.", Computed: true,
				Sensitive: true, PlanModifiers: keep},
		},
	}
}

// privateImported marks a key imported and not applied since: the server does not keep expires_in, so an imported
// key's state has none, and the first expires_in configured for it is no reason to replace it. ImportState sets it
// to 1; Update clears it, and so does Read once the state the import reconciled has been through an apply
// (nextImportStage).
const privateImported = "imported"

// nextImportStage is what Read makes of the imported flag. A key whose first apply after the import changed nothing
// gets no Update, so Read clears the flag, a stage at a time: the import's own Read moves it from 1 to 2, the
// refresh of the next plan or apply from 2 to 3, and only a refresh of a state an apply saved with 3 clears it.
// The refresh of a plan alone is not saved, so every plan before the first apply still sees the flag. Unknown
// values clear it.
func nextImportStage(v []byte) []byte {
	switch string(v) {
	case "1":
		return []byte("2")
	case "2":
		return []byte("3")
	}
	return nil
}

// privateConfigured lists the restrictions (restrictionAttrs) the configuration set when the key was last created
// or updated, as a JSON array of attribute names. Unset, they are computed: the server's values stay in the state,
// and a removal from the configuration would plan no change. replaceWhenRemoved tells the two apart with it.
const privateConfigured = "configured"

// restrictionAttrs are the Optional and Computed attributes that restrict a key, or lift a restriction.
var restrictionAttrs = []string{"repositories", "read_only", "never_expires"}

// privateGetter reads private state: the framework's ProviderData in a plan modifier, ModifyPlan and Read.
type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

// privateSetter writes private state.
type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// recordConfigured stores which restrictions config sets (privateConfigured).
func recordConfigured(ctx context.Context, config tfsdk.Config, private privateSetter) diag.Diagnostics {
	var m tokenModel
	diags := config.Get(ctx, &m)
	if diags.HasError() {
		return diags
	}
	names := []string{}
	for i, v := range []interface{ IsNull() bool }{m.Repositories, m.ReadOnly, m.NeverExpires} {
		if !v.IsNull() {
			names = append(names, restrictionAttrs[i])
		}
	}
	b, _ := json.Marshal(names)
	return append(diags, private.SetKey(ctx, privateConfigured, b)...)
}

// wasConfigured reports whether attr was set in the configuration the key was last applied with. A key imported
// and not applied since has no record: what its configuration was is unknown.
func wasConfigured(ctx context.Context, private privateGetter, attr string, diags *diag.Diagnostics) bool {
	if private == nil {
		return false
	}
	imported, d := private.GetKey(ctx, privateImported)
	diags.Append(d...)
	rec, d := private.GetKey(ctx, privateConfigured)
	diags.Append(d...)
	var names []string
	if len(imported) > 0 || len(rec) == 0 || json.Unmarshal(rec, &names) != nil {
		return false
	}
	return slices.Contains(names, attr)
}

// replaceWhenRemoved replaces the key when a restriction is removed from the configuration: Optional and Computed,
// the attribute would plan the state's value (UseStateForUnknown), and the key would keep the restriction. Only a
// value that restricts (a repository list, read_only) or lifts the expiry (never_expires) is replaced: a removed
// false or empty list is what the server decides anyway, unless the provider's own key is limited, and then the
// new key would be limited too. It comes after UseStateForUnknown.
type replaceWhenRemoved struct{ attr string }

func (m replaceWhenRemoved) Description(context.Context) string {
	return "Removing a restriction from the configuration replaces the key."
}

func (m replaceWhenRemoved) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

// removed reports whether a restriction the state holds was configured and no longer is. Not when the key is
// created or destroyed.
func (m replaceWhenRemoved) removed(ctx context.Context, state tfsdk.State, plan tfsdk.Plan, config interface{ IsNull() bool },
	restricts bool, private privateGetter, diags *diag.Diagnostics) bool {
	return !state.Raw.IsNull() && !plan.Raw.IsNull() && config.IsNull() && restricts && wasConfigured(ctx, private, m.attr, diags)
}

func (m replaceWhenRemoved) PlanModifySet(ctx context.Context, req planmodifier.SetRequest, resp *planmodifier.SetResponse) {
	if req.Private == nil {
		return
	}
	restricts := !req.StateValue.IsNull() && !req.StateValue.IsUnknown() && len(req.StateValue.Elements()) > 0
	if m.removed(ctx, req.State, req.Plan, req.ConfigValue, restricts, req.Private, &resp.Diagnostics) {
		resp.PlanValue = types.SetUnknown(types.StringType)
		resp.RequiresReplace = true
	}
}

func (m replaceWhenRemoved) PlanModifyBool(ctx context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	if req.Private == nil {
		return
	}
	if m.removed(ctx, req.State, req.Plan, req.ConfigValue, req.StateValue.ValueBool(), req.Private, &resp.Diagnostics) {
		resp.PlanValue = types.BoolUnknown()
		resp.RequiresReplace = true
	}
}

func replaceUnlessImported(ctx context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
	resp.RequiresReplace = true
	if req.StateValue.IsNull() && req.Private != nil {
		v, diags := req.Private.GetKey(ctx, privateImported)
		resp.Diagnostics.Append(diags...)
		resp.RequiresReplace = len(v) == 0
	}
}

// ModifyPlan marks what a rotation changes as unknown when rotate_when changes, and replaces an expired key.
func (r *tokenResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state tokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if expired(state.ExpiresAt, time.Now()) {
		// The server keeps an expired key listed for a while: replace it, which also revokes the expired one.
		for _, a := range []string{"id", "secret", "hint", "expires_at", "owner"} {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(a), types.StringUnknown())...)
		}
		resp.RequiresReplace = append(resp.RequiresReplace, path.Root("expires_at"))
		return
	}
	if plan.RotateWhen.Equal(state.RotateWhen) {
		return
	}
	for _, a := range []string{"secret", "hint", "expires_at"} {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(a), types.StringUnknown())...)
	}
}

// expirySkew is how long after its expires_at a key counts as expired here: the server judges expiry by its own
// clock, and a key replaced while the server still takes it would be revoked early by a client clock running ahead.
// A variable for the acceptance tests, which cannot wait that long.
var expirySkew = 5 * time.Minute

// expired reports whether now is more than expirySkew past an RFC 3339 expires_at. Empty (no expiry) is not
// expired.
func expired(at types.String, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, at.ValueString())
	return err == nil && now.After(t.Add(expirySkew))
}

func tokenFromAPI(t *apimodel.Token, secret string, prior *tokenModel) tokenModel {
	if prior == nil {
		prior = &tokenModel{}
	}
	m := tokenModel{
		ID:             types.StringValue(strconv.Itoa(deref(t.Id))),
		ServiceAccount: prior.ServiceAccount,
		Name:           types.StringValue(deref(t.Name)),
		Repositories:   prior.Repositories,
		ReadOnly:       types.BoolValue(deref(t.ReadOnly)),
		ExpiresIn:      prior.ExpiresIn,
		NeverExpires:   prior.NeverExpires,
		RotateWhen:     prior.RotateWhen,
		ExpiresAt:      types.StringValue(timeString(t.ExpiresAt)),
		Owner:          types.StringValue(deref(t.Owner)),
		Hint:           types.StringValue(deref(t.Hint)),
		Secret:         prior.Secret,
	}
	if secret != "" {
		m.Secret = types.StringValue(secret)
	}
	if m.Secret.IsUnknown() {
		m.Secret = types.StringNull()
	}
	// What the server has, unless the prior value means the same (the order of a set does not matter).
	if api := setOrEmpty(t.Repositories); m.Repositories.IsNull() || m.Repositories.IsUnknown() || !sameStrings(m.Repositories, api) {
		m.Repositories = api
	}
	if m.NeverExpires.IsNull() || m.NeverExpires.IsUnknown() {
		m.NeverExpires = types.BoolValue(t.ExpiresAt == nil)
	}
	if m.ExpiresIn.IsUnknown() {
		m.ExpiresIn = types.StringNull()
	}
	if m.ServiceAccount.IsUnknown() || m.ServiceAccount.IsNull() {
		m.ServiceAccount = types.StringNull()
	}
	return m
}

func (r *tokenResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan tokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	in := &apimodel.PostApiV1TokensJSONBody{
		Name:         plan.Name.ValueString(),
		Repositories: stringsOf(ctx, plan.Repositories, &resp.Diagnostics),
		ReadOnly:     boolPtr(plan.ReadOnly),
		ExpiresIn:    strPtr(plan.ExpiresIn),
		NeverExpires: boolPtr(plan.NeverExpires),
	}
	if r.serviceAccount {
		in.ServiceAccount = strPtr(plan.ServiceAccount)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreateToken(ctx, in)
	if err != nil {
		apiError(&resp.Diagnostics, "Creating the API key", err)
		return
	}
	state := tokenFromAPI(&out.Token, out.Secret, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(recordConfigured(ctx, req.Config, resp.Private)...)
}

// find returns the key with id, or nil if it is gone (revoked, or deleted with its owner).
func (r *tokenResource) find(ctx context.Context, serviceAccount string, id int64) (*apimodel.Token, error) {
	tokens, err := r.client.ListTokens(ctx, serviceAccount)
	if serviceAccount != "" && client.IsNotFound(err) {
		return nil, nil // the service account is gone
	}
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if int64(deref(tokens[i].Id)) == id {
			return &tokens[i], nil
		}
	}
	return nil, nil
}

func (r *tokenResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior tokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := strconv.ParseInt(prior.ID.ValueString(), 10, 64)
	if err != nil {
		resp.Diagnostics.AddError("Invalid key id", fmt.Sprintf("%q is not a key id", prior.ID.ValueString()))
		return
	}
	t, err := r.find(ctx, prior.ServiceAccount.ValueString(), id)
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the API key", err)
		return
	}
	if t == nil {
		// Revoked, or deleted (with its owner, or a while after it expired): plan a new one. A key that has
		// expired but is still listed stays in the state, and ModifyPlan replaces it.
		resp.State.RemoveResource(ctx)
		return
	}
	state := tokenFromAPI(t, "", &prior)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	if v, diags := resp.Private.GetKey(ctx, privateImported); len(v) > 0 || diags.HasError() {
		resp.Diagnostics.Append(diags...)
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, privateImported, nextImportStage(v))...)
	}
}

func (r *tokenResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior tokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Everything else requires replacement, but for expires_in set after an import and the server's values of
	// unset attributes: only rotate_when changes the key.
	state := plan
	if !plan.RotateWhen.Equal(prior.RotateWhen) {
		id, _ := strconv.ParseInt(prior.ID.ValueString(), 10, 64)
		out, err := r.client.RotateToken(ctx, id)
		if err != nil {
			apiError(&resp.Diagnostics, "Rotating the API key", err)
			return
		}
		state = tokenFromAPI(&out.Token, out.Secret, &plan)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, privateImported, nil)...)
	resp.Diagnostics.Append(recordConfigured(ctx, req.Config, resp.Private)...)
}

func (r *tokenResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state tokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, _ := strconv.ParseInt(state.ID.ValueString(), 10, 64)
	if err := r.client.RevokeToken(ctx, id); err != nil && !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Revoking the API key", err)
	}
}

func (r *tokenResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if r.serviceAccount {
		sa, rest, ok := strings.Cut(req.ID, "/")
		if !ok || sa == "" {
			resp.Diagnostics.AddError("Invalid import id", "Import a service account key with <service account>/<id>.")
			return
		}
		id = rest
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("service_account"), sa)...)
	}
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("%q is not a numeric key id", id))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, privateImported, []byte("1"))...)
}
