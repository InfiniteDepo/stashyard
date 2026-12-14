// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

var (
	_ resource.ResourceWithImportState    = (*repositoryResource)(nil)
	_ resource.ResourceWithValidateConfig = (*repositoryResource)(nil)
)

type repositoryResource struct{ base }

// NewRepositoryResource is the stashyard_repository resource.
func NewRepositoryResource() resource.Resource { return &repositoryResource{} }

func (r *repositoryResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_repository"
}

func optStr(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc, Optional: true}
}

func optDuration(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc + " A Go duration such as `10m`, or days such as `30d`; " +
		"an equivalent value the server writes differently (`10m0s`) is no change.", Optional: true}
}

func optBoolAttr(desc string) schema.BoolAttribute {
	return schema.BoolAttribute{MarkdownDescription: desc, Optional: true}
}

func optInt(desc string) schema.Int64Attribute {
	return schema.Int64Attribute{MarkdownDescription: desc, Optional: true}
}

func optStrList(desc string) schema.ListAttribute {
	return schema.ListAttribute{MarkdownDescription: desc, Optional: true, ElementType: types.StringType}
}

func secretStr(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc + " Sensitive, and stored in the Terraform state. The server " +
		"never returns it: a change made elsewhere is not detected, one cleared elsewhere is set again, and an import " +
		"leaves it empty.", Optional: true, Sensitive: true}
}

func cleanupRuleAttributes() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"name":  optStr("A name for the rule, shown in previews and runs."),
		"paths": optStrList("Path patterns the rule applies to, such as `snapshots/**`; all paths if empty."),
		"action": schema.StringAttribute{MarkdownDescription: "`cleanup` deletes what matches; `keep` protects it from later rules.",
			Required: true, Validators: []validator.String{stringvalidator.OneOf("cleanup", "keep")}},
		"older_than":          optDuration("Match artifacts uploaded longer ago than this."),
		"not_downloaded_for":  optDuration("Match artifacts not downloaded for this long."),
		"keep_latest":         optInt("Keep this many of the newest versions of each package."),
		"max_size":            optStr("Clean up the oldest artifacts until the repository is under this size: bytes, or with a unit such as `10GiB`."),
		"prerelease_only":     optBoolAttr("Match pre-release versions only."),
		"allow_delete_latest": optBoolAttr("Allow deleting a package's latest version."),
	}
}

func (r *repositoryResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A repository: local (stores what is uploaded), remote (proxies and caches an upstream) or " +
			"virtual (one URL for several repositories of the format). Set the block that matches `type`: `local`, " +
			"`remote` or `virtual`. Deleting the resource deletes the repository **and its artifacts**.\n\n" +
			"Needs an admin. See the [REST API](https://github.com/InfiniteDepo/stashyard/blob/main/api/openapi.yaml) " +
			"for what each setting does.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{MarkdownDescription: "The repository name.", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{MarkdownDescription: "Name: 1-64 characters of `a-z`, `0-9`, `.`, `_` and `-`, " +
				"starting with a letter or digit. Changing it replaces the repository.", Required: true, PlanModifiers: replace},
			"format": schema.StringAttribute{MarkdownDescription: "Package format, such as `generic`, `docker`, `npm` or " +
				"`maven` (the `stashyard_formats` data source lists them). Changing it replaces the repository.",
				Required: true, PlanModifiers: replace},
			"type": schema.StringAttribute{MarkdownDescription: "`local`, `remote` or `virtual`. Changing it replaces the repository.",
				Required: true, PlanModifiers: replace,
				Validators: []validator.String{stringvalidator.OneOf("local", "remote", "virtual")}},
			"description": schema.StringAttribute{MarkdownDescription: "Description." + homeCopiedNote,
				Optional: true, Computed: true, PlanModifiers: []planmodifier.String{homeCopied{}}},
			"anonymous_read": optBoolAttr("Allow reads without credentials. Default `false`."),
			"local": schema.SingleNestedAttribute{
				MarkdownDescription: "Settings of a local repository.",
				Optional:            true,
				PlanModifiers:       []planmodifier.Object{replicaStaysOne()},
				Attributes: map[string]schema.Attribute{
					"allow_overwrite": schema.BoolAttribute{MarkdownDescription: "Let an upload replace an existing artifact at the same path, where no overwrite rule decides. Default `false`." + homeCopiedNote,
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Bool{homeCopied{}}},
					"overwrite_rules": schema.ListNestedAttribute{
						MarkdownDescription: "Ordered rules deciding whether an upload may replace an existing artifact: the first whose pattern matches decides." + homeCopiedNote,
						Optional:            true,
						Computed:            true,
						PlanModifiers:       []planmodifier.List{homeCopied{}},
						NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
							"pattern": schema.StringAttribute{MarkdownDescription: "Path pattern: `*` within a segment, `**` any number of segments, `?` one character.", Required: true},
							"allow":   schema.BoolAttribute{MarkdownDescription: "`true` lets uploads replace matching paths; `false` makes them immutable.", Required: true},
						}},
					},
					"max_upload_size": schema.Int64Attribute{MarkdownDescription: "Largest upload in bytes; 0 or unset for the server's limit." + homeCopiedNote,
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Int64{homeCopied{}}},
					"version_policy": schema.StringAttribute{MarkdownDescription: "Maven only: `releases` or `snapshots`; unset accepts both." + homeCopiedNote,
						Optional: true, Computed: true, PlanModifiers: []planmodifier.String{homeCopied{}}},
					"distribution": schema.StringAttribute{MarkdownDescription: "apt, apk and rpm only: the distribution release, such as `debian:12` or `alpine:v3.18`." + homeCopiedNote,
						Optional: true, Computed: true, PlanModifiers: []planmodifier.String{homeCopied{}}},
					"replication": replicationAttribute(),
					"replica":     replicaAttribute(),
					"quota": schema.SingleNestedAttribute{
						MarkdownDescription: "Storage limits; 0 or unset means no limit. An upload over a hard limit is refused.",
						Optional:            true,
						Attributes: map[string]schema.Attribute{
							"soft_bytes":     optInt("Warn above this many logical bytes."),
							"hard_bytes":     optInt("Refuse uploads above this many logical bytes."),
							"soft_artifacts": optInt("Warn above this many artifacts."),
							"hard_artifacts": optInt("Refuse uploads above this many artifacts."),
						},
					},
					"export_targets": schema.ListNestedAttribute{
						MarkdownDescription: "Generic repositories only: copy every uploaded file to these Azure Blob containers or S3 buckets (at most 8).",
						Optional:            true,
						NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
							"name": schema.StringAttribute{MarkdownDescription: "Identifies the target.", Required: true},
							"type": schema.StringAttribute{MarkdownDescription: "`azure` or `s3`.", Required: true,
								Validators: []validator.String{stringvalidator.OneOf("azure", "s3")}},
							"account":   optStr("azure: the storage account."),
							"container": optStr("azure: the container."),
							"bucket":    optStr("s3: the bucket."),
							"region":    optStr("s3: the bucket's region."),
							"prefix":    optStr("Put before each file's path."),
							"endpoint":  optStr("Overrides the service URL."),
							"deletes":   optBoolAttr("Also delete files from the target when they are deleted from the repository."),
							"credentials": schema.SingleNestedAttribute{
								MarkdownDescription: "Optional; without them the node's cloud identity is used.",
								Optional:            true,
								Attributes: map[string]schema.Attribute{
									"account_key":       secretStr("azure: a storage account key."),
									"sas_token":         secretStr("azure: a SAS token for the container."),
									"access_key_id":     optStr("s3: a static access key ID."),
									"secret_access_key": secretStr("s3: the secret access key."),
									"role_arn":          optStr("s3: an IAM role to assume."),
									"external_id":       optStr("s3: the role's external ID."),
								},
							},
						}},
					},
				},
			},
			"remote": schema.SingleNestedAttribute{
				MarkdownDescription: "Settings of a remote repository.",
				Optional:            true,
				Attributes: map[string]schema.Attribute{
					"url":             schema.StringAttribute{MarkdownDescription: "The upstream's URL.", Required: true},
					"username":        optStr("Username at the upstream."),
					"password":        secretStr("Password at the upstream. Removing it from the configuration clears it."),
					"offline":         optBoolAttr("Serve only what is cached."),
					"metadata_ttl":    optDuration("How long metadata is cached."),
					"timeout":         optDuration("Timeout of upstream requests."),
					"rate_limit_wait": optDuration("How long a download keeps retrying an upstream that rate limits it."),
					"include":         optStrList("Only these path patterns are proxied."),
					"exclude":         optStrList("These path patterns are not proxied."),
					"distribution":    optStr("apt, apk and rpm only: the distribution release."),
					"file_hosts":      optStrList("Hosts besides the upstream's that files may be fetched from."),
					"sumdb_keys":      optStrList("Go only: verifier keys of checksum databases named in `file_hosts`."),
					"cloud_auth": schema.SingleNestedAttribute{
						MarkdownDescription: "Docker only: registry credentials from a cloud identity.",
						Optional:            true,
						Attributes: map[string]schema.Attribute{
							"type": schema.StringAttribute{MarkdownDescription: "`ecr` or `acr`.", Required: true,
								Validators: []validator.String{stringvalidator.OneOf("ecr", "acr")}},
							"region":      optStr("ecr: the AWS region."),
							"role_arn":    optStr("ecr: an IAM role to assume."),
							"external_id": optStr("ecr: the role's external ID."),
							"tenant_id":   optStr("acr: the Entra ID tenant."),
						},
					},
				},
			},
			"virtual": schema.SingleNestedAttribute{
				MarkdownDescription: "Settings of a virtual repository.",
				Optional:            true,
				Attributes: map[string]schema.Attribute{
					"members":        optStrList("Member repositories, in resolution order."),
					"default_deploy": optStr("The local member that uploads go to."),
				},
			},
			"vulnerabilities": schema.SingleNestedAttribute{
				MarkdownDescription: "Overrides of the global vulnerability policy; unset fields inherit it.",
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
			"cleanup": schema.SingleNestedAttribute{
				MarkdownDescription: "Cleanup and retention. Local and remote repositories only.",
				Optional:            true,
				Attributes: map[string]schema.Attribute{
					"enabled": optBoolAttr("Run on the schedule."),
					"schedule": schema.SingleNestedAttribute{Optional: true, MarkdownDescription: "When cleanup runs.",
						Attributes: map[string]schema.Attribute{
							"at":    optStr("UTC time of day, such as `02:00`."),
							"every": optDuration("Interval, such as `1d`."),
						}},
					"rules": schema.ListNestedAttribute{MarkdownDescription: "Rules, in order.", Optional: true,
						NestedObject: schema.NestedAttributeObject{Attributes: cleanupRuleAttributes()}},
					"default": schema.SingleNestedAttribute{MarkdownDescription: "The rule for artifacts no rule matches.",
						Optional: true, Attributes: cleanupRuleAttributes()},
					"trash": schema.SingleNestedAttribute{Optional: true, MarkdownDescription: "Keep cleaned-up artifacts in the trash.",
						Attributes: map[string]schema.Attribute{
							"enabled":   optBoolAttr("Move cleaned-up artifacts to the trash."),
							"retention": optDuration("How long the trash keeps them."),
						}},
				},
			},
		},
	}
}

func (r *repositoryResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m repositoryModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Type.IsUnknown() || m.Type.IsNull() {
		return
	}
	kind := m.Type.ValueString()
	for name, set := range map[string]bool{"local": m.Local != nil, "remote": m.Remote != nil, "virtual": m.Virtual != nil} {
		if set && name != kind {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Block does not match type",
				"A "+kind+" repository takes only the "+kind+" block.")
		}
	}
	if kind == "remote" && m.Remote == nil {
		resp.Diagnostics.AddAttributeError(path.Root("remote"), "Missing remote block", "A remote repository needs remote.url.")
	}
	if kind == "virtual" && m.Cleanup != nil {
		resp.Diagnostics.AddAttributeError(path.Root("cleanup"), "Cleanup on a virtual repository",
			"Virtual repositories store nothing to clean up; set cleanup on their members.")
	}
	validateReplica(&m, &resp.Diagnostics)
}

func (r *repositoryResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan repositoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := plan.toAPI(ctx, nil, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreateRepository(ctx, in)
	if err != nil {
		apiError(&resp.Diagnostics, "Creating the repository", err)
		return
	}
	state := repositoryFromAPI(out, &plan)
	keepPlannedHomeFields(&state, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *repositoryResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior repositoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetRepository(ctx, prior.Name.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the repository", err)
		return
	}
	p := &prior
	if prior.Format.IsNull() {
		p = nil // just imported
	}
	state := repositoryFromAPI(out, p)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *repositoryResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior repositoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := plan.toAPI(ctx, &prior, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Keep what the provider does not manage (repository_preserve.go).
	cur, err := r.client.GetRepositoryDocument(ctx, plan.Name.ValueString())
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the repository", err)
		return
	}
	body, err := preserveUnmanaged(in, cur)
	if err != nil {
		resp.Diagnostics.AddError("Updating the repository", err.Error())
		return
	}
	out, err := r.client.UpdateRepository(ctx, plan.Name.ValueString(), body)
	if err != nil {
		apiError(&resp.Diagnostics, "Updating the repository", err)
		return
	}
	state := repositoryFromAPI(out, &plan)
	keepPlannedHomeFields(&state, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *repositoryResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state repositoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteRepository(ctx, state.Name.ValueString()); err != nil && !client.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Deleting the repository", err)
	}
}

func (r *repositoryResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}
