// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

// The buildRetention setting (ADR 0022, docs/how-to/builds.md#build-retention): global rules on build names.

const settingBuildRetention = "buildRetention"

type buildRetentionModel struct {
	Schedule *cleanupSchedule          `tfsdk:"schedule"`
	Rules    []buildRetentionRuleModel `tfsdk:"rules"`
}

type buildRetentionRuleModel struct {
	Name            types.String                `tfsdk:"name"`
	Builds          types.List                  `tfsdk:"builds"`
	Action          types.String                `tfsdk:"action"`
	OlderThan       types.String                `tfsdk:"older_than"`
	KeepLatest      types.Int64                 `tfsdk:"keep_latest"`
	Exclude         *buildRetentionExcludeModel `tfsdk:"exclude"`
	DeleteArtifacts types.Bool                  `tfsdk:"delete_artifacts"`
}

type buildRetentionExcludeModel struct {
	PromotionStatus types.List `tfsdk:"promotion_status"`
	Properties      types.Map  `tfsdk:"properties"`
	Open            types.Bool `tfsdk:"open"`
}

func buildRetentionAttribute() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		MarkdownDescription: "Build retention, for `buildRetention`: the first rule whose patterns match a build's name " +
			"decides, and a build no rule matches is kept. A delete rule needs `older_than` or `keep_latest`; a keep " +
			"rule takes neither, nor `exclude` or `delete_artifacts`.",
		Optional: true,
		Attributes: map[string]schema.Attribute{
			"schedule": schema.SingleNestedAttribute{Optional: true,
				MarkdownDescription: "When runs start; daily at 02:00 UTC if unset.",
				Attributes: map[string]schema.Attribute{
					"at":    optStr("UTC time of day, such as `03:00`."),
					"every": optDuration("Interval, such as `1d`."),
				}},
			"rules": schema.ListNestedAttribute{MarkdownDescription: "Rules, in order.", Required: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"name": schema.StringAttribute{MarkdownDescription: "Name, shown in previews, run history and the audit log.",
						Optional: true, Validators: []validator.String{stringvalidator.LengthAtMost(128)}},
					"builds": schema.ListAttribute{MarkdownDescription: "Build names or patterns, such as `nightly-*`.",
						Required: true, ElementType: types.StringType, Validators: []validator.List{listvalidator.SizeAtLeast(1),
							listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))}},
					"action": schema.StringAttribute{MarkdownDescription: "`delete` (the server's default when unset) or `keep`.",
						Optional: true, Validators: []validator.String{stringvalidator.OneOf("delete", "keep")}},
					"older_than": optDuration("Match builds closed (recorded, if open) longer ago than this."),
					"keep_latest": schema.Int64Attribute{MarkdownDescription: "Never match the N most recently recorded builds of each name.",
						Optional: true, Validators: []validator.Int64{int64validator.AtLeast(0)}},
					"exclude": schema.SingleNestedAttribute{Optional: true,
						MarkdownDescription: "Keep builds the rule selected that match any of these.",
						Attributes: map[string]schema.Attribute{
							"promotion_status": optStrList("Keep a build whose latest promotion to any target has one of these statuses, such as `released`."),
							"properties": schema.MapAttribute{MarkdownDescription: "Keep a build that carries one of these properties with this value.",
								Optional: true, ElementType: types.StringType},
							"open": optBoolAttr("Keep open builds; the server keeps them when unset."),
						}},
					"delete_artifacts": optBoolAttr("Also delete, into the trash, the artifacts a deleted build produced " +
						"that nothing else protects. Otherwise each repository's cleanup policy decides about them later."),
				}},
			},
		},
	}
}

// validate checks the rules the server refuses, where the configuration is known (internal/repo/buildretention.go,
// Validate): a keep rule takes no criteria, exclusions or delete_artifacts, and a delete rule needs older_than or
// keep_latest, so that no rule deletes every build of a name.
func (b *buildRetentionModel) validate() diag.Diagnostics {
	var diags diag.Diagnostics
	for i, r := range b.Rules {
		at := path.Root("build_retention").AtName("rules").AtListIndex(i)
		olderThan := !r.OlderThan.IsNull() && !r.OlderThan.IsUnknown()
		keepLatest := !r.KeepLatest.IsNull() && !r.KeepLatest.IsUnknown() && r.KeepLatest.ValueInt64() != 0
		switch {
		case r.Action.IsUnknown():
		case r.Action.ValueString() == "keep":
			if olderThan || keepLatest || r.Exclude != nil || r.DeleteArtifacts.ValueBool() {
				diags.AddAttributeError(at, "Keep rule with criteria",
					"A keep rule takes no older_than, keep_latest, exclude or delete_artifacts.")
			}
		default: // delete, the server's default
			if r.OlderThan.IsNull() && !r.KeepLatest.IsUnknown() && !keepLatest {
				diags.AddAttributeError(at, "Delete rule without criteria",
					"A delete rule needs older_than or keep_latest, so that it does not delete every build of a name.")
			}
		}
	}
	return diags
}

func (b *buildRetentionModel) toAPI(ctx context.Context, diags *diag.Diagnostics) *apimodel.BuildRetention {
	out := &apimodel.BuildRetention{Rules: make([]apimodel.BuildRetentionRule, 0, len(b.Rules))}
	if s := b.Schedule; s != nil {
		sc := ensure(&out.Schedule)
		sc.At, sc.Every = strPtr(s.At), strPtr(s.Every)
	}
	for _, r := range b.Rules {
		rule := apimodel.BuildRetentionRule{
			Name:            strPtr(r.Name),
			Builds:          deref(stringsOf(ctx, r.Builds, diags)),
			OlderThan:       strPtr(r.OlderThan),
			DeleteArtifacts: boolPtr(r.DeleteArtifacts),
		}
		if a := strPtr(r.Action); a != nil {
			rule.Action = ptrTo(apimodel.BuildRetentionRuleAction(*a))
		}
		if n := int64Ptr(r.KeepLatest); n != nil {
			rule.KeepLatest = ptrTo(int(*n))
		}
		if e := r.Exclude; e != nil {
			ex := ensure(&rule.Exclude)
			ex.PromotionStatus, ex.Open = stringsOf(ctx, e.PromotionStatus, diags), boolPtr(e.Open)
			if !e.Properties.IsNull() && !e.Properties.IsUnknown() {
				props := map[string]string{}
				diags.Append(e.Properties.ElementsAs(ctx, &props, false)...)
				ex.Properties = &props
			}
		}
		out.Rules = append(out.Rules, rule)
	}
	return out
}

// buildRetentionFromAPI maps the saved setting back, keeping the configured spelling of equal values (prior may be
// nil, after an import).
func buildRetentionFromAPI(v *apimodel.BuildRetention, prior *buildRetentionModel) *buildRetentionModel {
	p := prior
	if p == nil {
		p = &buildRetentionModel{}
	}
	out := &buildRetentionModel{Rules: []buildRetentionRuleModel{}}
	if s := v.Schedule; s != nil {
		ps := p.Schedule
		if ps == nil {
			ps = &cleanupSchedule{}
		}
		out.Schedule = &cleanupSchedule{At: optString(ps.At, s.At, nil), Every: optString(ps.Every, s.Every, sameDuration)}
		if p.Schedule == nil && out.Schedule.At.IsNull() && out.Schedule.Every.IsNull() {
			out.Schedule = nil
		}
	}
	for i, r := range v.Rules {
		pr := &buildRetentionRuleModel{}
		if i < len(p.Rules) {
			pr = &p.Rules[i]
		}
		var keep *int64
		if r.KeepLatest != nil {
			keep = ptrTo(int64(*r.KeepLatest))
		}
		var action *string
		if r.Action != nil {
			action = ptrTo(string(*r.Action))
		}
		rule := buildRetentionRuleModel{
			Name:            optString(pr.Name, r.Name, nil),
			Builds:          listOf(r.Builds),
			Action:          optString(pr.Action, action, nil),
			OlderThan:       optString(pr.OlderThan, r.OlderThan, sameDuration),
			KeepLatest:      optInt64(pr.KeepLatest, keep),
			DeleteArtifacts: optBool(pr.DeleteArtifacts, r.DeleteArtifacts),
		}
		if e := r.Exclude; e != nil {
			pe := pr.Exclude
			if pe == nil {
				pe = &buildRetentionExcludeModel{}
			}
			ex := &buildRetentionExcludeModel{
				PromotionStatus: optList(pe.PromotionStatus, e.PromotionStatus),
				Properties:      optMap(pe.Properties, e.Properties),
				Open:            optBoolKeepFalse(e.Open),
			}
			if pr.Exclude != nil || !ex.PromotionStatus.IsNull() || !ex.Properties.IsNull() || !ex.Open.IsNull() {
				rule.Exclude = ex
			}
		}
		out.Rules = append(out.Rules, rule)
	}
	return out
}

// optMap maps an API map of strings back: empty stays null unless the prior value was an empty map.
func optMap(prior types.Map, api *map[string]string) types.Map {
	if api == nil || len(*api) == 0 {
		if !prior.IsNull() && !prior.IsUnknown() && len(prior.Elements()) == 0 {
			return prior
		}
		return types.MapNull(types.StringType)
	}
	m, _ := types.MapValueFrom(context.Background(), types.StringType, *api)
	return m
}

// optBoolKeepFalse maps an API bool whose false is a value of its own (open = false deletes open builds): the
// server's value whenever it returns one.
func optBoolKeepFalse(api *bool) types.Bool {
	if api != nil {
		return types.BoolValue(*api)
	}
	return types.BoolNull()
}
