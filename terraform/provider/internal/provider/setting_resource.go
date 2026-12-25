// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

// Setting keys.
const (
	settingVulnPolicy  = "vulnerabilityPolicy"
	settingTokenPolicy = "tokenPolicy"
)

var (
	_ resource.ResourceWithImportState    = (*settingResource)(nil)
	_ resource.ResourceWithValidateConfig = (*settingResource)(nil)
)

type settingResource struct{ base }

// NewSettingResource is the stashyard_setting resource.
func NewSettingResource() resource.Resource { return &settingResource{} }

type settingModel struct {
	ID                  types.String         `tfsdk:"id"`
	Key                 types.String         `tfsdk:"key"`
	VulnerabilityPolicy *vulnPolicyModel     `tfsdk:"vulnerability_policy"`
	TokenPolicy         *tokenPolicyModel    `tfsdk:"token_policy"`
	BuildRetention      *buildRetentionModel `tfsdk:"build_retention"`
}

// settingBlocks names the value block of each key.
var settingBlocks = map[string]string{
	settingVulnPolicy:     "vulnerability_policy",
	settingTokenPolicy:    "token_policy",
	settingBuildRetention: "build_retention",
}

// blocks reports which value blocks are set, by key.
func (m *settingModel) blocks() map[string]bool {
	return map[string]bool{
		settingVulnPolicy:     m.VulnerabilityPolicy != nil,
		settingTokenPolicy:    m.TokenPolicy != nil,
		settingBuildRetention: m.BuildRetention != nil,
	}
}

type tokenPolicyModel struct {
	MaxLifetime      types.String `tfsdk:"max_lifetime"`
	DefaultLifetime  types.String `tfsdk:"default_lifetime"`
	AllowNonExpiring types.Bool   `tfsdk:"allow_non_expiring"`
}

func (r *settingResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_setting"
}

func (r *settingResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A server-wide setting saved at run time, which overrides the configuration file on every " +
			"node: the global vulnerability policy (`key = \"vulnerabilityPolicy\"`, with `vulnerability_policy`), " +
			"the API key policy (`key = \"tokenPolicy\"`, with `token_policy`) or build retention " +
			"(`key = \"buildRetention\"`, with `build_retention`). Destroying the resource resets the setting to the " +
			"configured value (for build retention: none, so no build is deleted); a reset made elsewhere removes it " +
			"from the state. Needs an admin. Import with the key.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{MarkdownDescription: "The key.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"key": schema.StringAttribute{MarkdownDescription: "`vulnerabilityPolicy`, `tokenPolicy` or `buildRetention`.", Required: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.OneOf(settingVulnPolicy, settingTokenPolicy, settingBuildRetention)}},
			"vulnerability_policy": schema.SingleNestedAttribute{
				MarkdownDescription: "The global vulnerability policy, for `vulnerabilityPolicy`.",
				Optional:            true,
				Attributes: map[string]schema.Attribute{
					"mode": schema.StringAttribute{MarkdownDescription: "`block`, `report-only` or `off`.", Optional: true,
						Validators: []validator.String{stringvalidator.OneOf("block", "report-only", "off")}},
					"severities":     optStrList("Severities that count: `critical`, `high`, `medium`, `low`, `unknown`."),
					"fixed_only":     optBoolAttr("Count only vulnerabilities with a fixed version."),
					"allow_licenses": optStrList("Allowed licenses (SPDX ids)."),
					"deny_licenses":  optStrList("Denied licenses (SPDX ids)."),
					"min_age":        optDuration("Refuse package versions published less than this long ago."),
				},
			},
			"token_policy": schema.SingleNestedAttribute{
				MarkdownDescription: "The API key policy, for `tokenPolicy`.",
				Optional:            true,
				Attributes: map[string]schema.Attribute{
					"max_lifetime":       schema.StringAttribute{MarkdownDescription: "Longest key lifetime, such as `365d`; groups can raise or lower it.", Required: true},
					"default_lifetime":   schema.StringAttribute{MarkdownDescription: "Lifetime of keys created without one, such as `90d`.", Required: true},
					"allow_non_expiring": optBoolAttr("Allow keys that never expire."),
				},
			},
			"build_retention": buildRetentionAttribute(),
		},
	}
}

func (r *settingResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m settingModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Key.IsUnknown() {
		return
	}
	key := m.Key.ValueString()
	block, ok := settingBlocks[key]
	if !ok {
		return
	}
	for k, set := range m.blocks() {
		if set != (k == key) {
			resp.Diagnostics.AddAttributeError(path.Root(block), "Wrong value block",
				"key "+key+" takes "+block+" (only).")
			return
		}
	}
	if m.BuildRetention != nil {
		resp.Diagnostics.Append(m.BuildRetention.validate()...)
	}
}

func (m *settingModel) value(ctx context.Context, diags *diag.Diagnostics) any {
	switch m.Key.ValueString() {
	case settingVulnPolicy:
		return m.VulnerabilityPolicy.toAPI(ctx, diags)
	case settingBuildRetention:
		return m.BuildRetention.toAPI(ctx, diags)
	}
	return &apimodel.TokenPolicySetting{
		MaxLifetime:      m.TokenPolicy.MaxLifetime.ValueString(),
		DefaultLifetime:  m.TokenPolicy.DefaultLifetime.ValueString(),
		AllowNonExpiring: ptrTo(m.TokenPolicy.AllowNonExpiring.ValueBool()),
	}
}

// settingFromAPI maps a saved setting back. The value is untyped in the spec (one of three schemas), so it is
// decoded again into the model of the key.
func settingFromAPI(key string, s *apimodel.Setting, prior *settingModel) (settingModel, error) {
	if prior == nil {
		prior = &settingModel{}
	}
	m := settingModel{ID: types.StringValue(key), Key: types.StringValue(key)}
	raw, err := json.Marshal(s.Value)
	if err != nil {
		return m, err
	}
	switch key {
	case settingVulnPolicy:
		var v apimodel.VulnPolicy
		if err := json.Unmarshal(raw, &v); err != nil {
			return m, err
		}
		m.VulnerabilityPolicy = vulnPolicyFromAPI(&v, prior.VulnerabilityPolicy)
	case settingTokenPolicy:
		var v apimodel.TokenPolicySetting
		if err := json.Unmarshal(raw, &v); err != nil {
			return m, err
		}
		p := prior.TokenPolicy
		if p == nil {
			p = &tokenPolicyModel{}
		}
		m.TokenPolicy = &tokenPolicyModel{
			MaxLifetime:      optString(p.MaxLifetime, &v.MaxLifetime, sameDuration),
			DefaultLifetime:  optString(p.DefaultLifetime, &v.DefaultLifetime, sameDuration),
			AllowNonExpiring: optBool(p.AllowNonExpiring, v.AllowNonExpiring),
		}
	case settingBuildRetention:
		var v apimodel.BuildRetention
		if err := json.Unmarshal(raw, &v); err != nil {
			return m, err
		}
		m.BuildRetention = buildRetentionFromAPI(&v, prior.BuildRetention)
	}
	return m, nil
}

func (r *settingResource) save(ctx context.Context, plan *settingModel, diags *diag.Diagnostics) *settingModel {
	v := plan.value(ctx, diags)
	if diags.HasError() {
		return nil
	}
	key := plan.Key.ValueString()
	out, err := r.client.PutSetting(ctx, key, v)
	if err != nil {
		apiError(diags, "Saving the setting", err)
		return nil
	}
	state, err := settingFromAPI(key, out, plan)
	if err != nil {
		diags.AddError("Decoding the setting", err.Error())
		return nil
	}
	return &state
}

func (r *settingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan settingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state := r.save(ctx, &plan, &resp.Diagnostics); state != nil {
		resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	}
}

func (r *settingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior settingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	all, err := r.client.ListSettings(ctx)
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the settings", err)
		return
	}
	key := prior.Key.ValueString()
	s, ok := all[key]
	if !ok || s.Source == nil || *s.Source != apimodel.Database {
		// Not saved (the configured value applies): nothing to manage.
		resp.State.RemoveResource(ctx)
		return
	}
	p := &prior
	if prior.VulnerabilityPolicy == nil && prior.TokenPolicy == nil && prior.BuildRetention == nil {
		p = nil // just imported
	}
	state, err := settingFromAPI(key, &s, p)
	if err != nil {
		resp.Diagnostics.AddError("Decoding the setting", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *settingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan settingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state := r.save(ctx, &plan, &resp.Diagnostics); state != nil {
		resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	}
}

func (r *settingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state settingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.ResetSetting(ctx, state.Key.ValueString()); err != nil {
		apiError(&resp.Diagnostics, "Resetting the setting", err)
	}
}

func (r *settingResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if _, ok := settingBlocks[req.ID]; !ok {
		resp.Diagnostics.AddError("Invalid import id", "Import a setting with its key: vulnerabilityPolicy, tokenPolicy or buildRetention.")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("key"), req.ID)...)
}
