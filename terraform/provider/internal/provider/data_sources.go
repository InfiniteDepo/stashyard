// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

func computedStr(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc, Computed: true}
}

func computedBool(desc string) schema.BoolAttribute {
	return schema.BoolAttribute{MarkdownDescription: desc, Computed: true}
}

func computedList(desc string) schema.ListAttribute {
	return schema.ListAttribute{MarkdownDescription: desc, Computed: true, ElementType: types.StringType}
}

func computedSet(desc string) schema.SetAttribute {
	return schema.SetAttribute{MarkdownDescription: desc, Computed: true, ElementType: types.StringType}
}

// stashyard_repository

type repositoryDataSource struct{ dsBase }

// NewRepositoryDataSource is the stashyard_repository data source.
func NewRepositoryDataSource() datasource.DataSource { return &repositoryDataSource{} }

type repositorySummary struct {
	Name           types.String `tfsdk:"name"`
	Format         types.String `tfsdk:"format"`
	Type           types.String `tfsdk:"type"`
	Description    types.String `tfsdk:"description"`
	AnonymousRead  types.Bool   `tfsdk:"anonymous_read"`
	RemoteURL      types.String `tfsdk:"remote_url"`
	VirtualMembers types.List   `tfsdk:"virtual_members"`
	DefaultDeploy  types.String `tfsdk:"default_deploy"`
}

func repositorySummaryAttributes(nameRequired bool) map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"name":            schema.StringAttribute{MarkdownDescription: "Name.", Required: nameRequired, Computed: !nameRequired},
		"format":          computedStr("Package format."),
		"type":            computedStr("`local`, `remote` or `virtual`."),
		"description":     computedStr("Description."),
		"anonymous_read":  computedBool("Whether reads need no credentials."),
		"remote_url":      computedStr("A remote repository's upstream URL."),
		"virtual_members": computedList("A virtual repository's members, in resolution order."),
		"default_deploy":  computedStr("A virtual repository's member that uploads go to."),
	}
}

func repositorySummaryFromAPI(r *apimodel.Repository) repositorySummary {
	s := repositorySummary{
		Name:           types.StringValue(r.Name),
		Format:         types.StringValue(r.Format),
		Type:           types.StringValue(string(r.Kind)),
		Description:    types.StringValue(deref(r.Description)),
		AnonymousRead:  types.BoolValue(deref(r.AnonymousRead)),
		RemoteURL:      types.StringValue(""),
		VirtualMembers: listOf(nil),
		DefaultDeploy:  types.StringValue(""),
	}
	if r.Remote != nil {
		s.RemoteURL = types.StringValue(r.Remote.Url)
	}
	if r.Virtual != nil {
		s.VirtualMembers = listOf(deref(r.Virtual.Members))
		s.DefaultDeploy = types.StringValue(deref(r.Virtual.DefaultDeploy))
	}
	return s
}

func (d *repositoryDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_repository"
}

func (d *repositoryDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A repository the provider's account can read.",
		Attributes:          repositorySummaryAttributes(true),
	}
}

func (d *repositoryDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m repositorySummary
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r, err := d.client.GetRepository(ctx, m.Name.ValueString())
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the repository", err)
		return
	}
	s := repositorySummaryFromAPI(r)
	resp.Diagnostics.Append(resp.State.Set(ctx, &s)...)
}

// stashyard_repositories

type repositoriesDataSource struct{ dsBase }

// NewRepositoriesDataSource is the stashyard_repositories data source.
func NewRepositoriesDataSource() datasource.DataSource { return &repositoriesDataSource{} }

type repositoriesModel struct {
	Format       types.String        `tfsdk:"format"`
	Type         types.String        `tfsdk:"type"`
	Repositories []repositorySummary `tfsdk:"repositories"`
}

func (d *repositoriesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_repositories"
}

func (d *repositoriesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The repositories the provider's account can read, optionally of one format or type, in name order.",
		Attributes: map[string]schema.Attribute{
			"format": schema.StringAttribute{MarkdownDescription: "Only repositories of this format.", Optional: true},
			"type": schema.StringAttribute{MarkdownDescription: "Only repositories of this type.", Optional: true,
				Validators: []validator.String{stringvalidator.OneOf("local", "remote", "virtual")}},
			"repositories": schema.ListNestedAttribute{
				MarkdownDescription: "The repositories.",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: repositorySummaryAttributes(false)},
			},
		},
	}
}

func (d *repositoriesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m repositoriesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	all, err := d.client.ListRepositories(ctx)
	if err != nil {
		apiError(&resp.Diagnostics, "Listing repositories", err)
		return
	}
	slices.SortFunc(all, func(a, b apimodel.Repository) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	m.Repositories = []repositorySummary{}
	for i := range all {
		r := &all[i]
		if (!m.Format.IsNull() && r.Format != m.Format.ValueString()) || (!m.Type.IsNull() && string(r.Kind) != m.Type.ValueString()) {
			continue
		}
		m.Repositories = append(m.Repositories, repositorySummaryFromAPI(r))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// stashyard_user

type userDataSource struct{ dsBase }

// NewUserDataSource is the stashyard_user data source.
func NewUserDataSource() datasource.DataSource { return &userDataSource{} }

type userDataModel struct {
	Username    types.String `tfsdk:"username"`
	DisplayName types.String `tfsdk:"display_name"`
	Email       types.String `tfsdk:"email"`
	Kind        types.String `tfsdk:"kind"`
	Source      types.String `tfsdk:"source"`
	Admin       types.Bool   `tfsdk:"admin"`
	Disabled    types.Bool   `tfsdk:"disabled"`
	OwnerGroup  types.String `tfsdk:"owner_group"`
	Groups      types.Set    `tfsdk:"groups"`
}

func (d *userDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func userAttributes(nameRequired bool) map[string]schema.Attribute {
	username := schema.StringAttribute{MarkdownDescription: "Username, in lower case.", Computed: true}
	if nameRequired {
		username = schema.StringAttribute{MarkdownDescription: "Username, in lower case.", Required: true, Validators: usernameValidators()}
	}
	return map[string]schema.Attribute{
		"username":     username,
		"display_name": computedStr("Display name."),
		"email":        computedStr("Email address."),
		"kind":         computedStr("`user` or `service`."),
		"source":       computedStr("`local`, or the SSO provider."),
		"admin":        computedBool("Administrator."),
		"disabled":     computedBool("Disabled."),
		"owner_group":  computedStr("The group owning a service account."),
		"groups":       computedSet("Groups the user is a member of."),
	}
}

func userDataFromAPI(u *apimodel.User) userDataModel {
	return userDataModel{
		Username:    types.StringValue(deref(u.Username)),
		DisplayName: types.StringValue(deref(u.DisplayName)),
		Email:       types.StringValue(deref(u.Email)),
		Kind:        types.StringValue(string(deref(u.Kind))),
		Source:      types.StringValue(deref(u.Source)),
		Admin:       types.BoolValue(deref(u.Admin)),
		Disabled:    types.BoolValue(deref(u.Disabled)),
		OwnerGroup:  types.StringValue(deref(u.OwnerGroup)),
		Groups:      setOrEmpty(u.Groups),
	}
}

func (d *userDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A user or service account. Needs an admin.",
		Attributes:          userAttributes(true),
	}
}

func (d *userDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m userDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	u, err := d.client.GetUser(ctx, m.Username.ValueString())
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the user", err)
		return
	}
	m = userDataFromAPI(u)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// stashyard_users

type usersDataSource struct{ dsBase }

// NewUsersDataSource is the stashyard_users data source.
func NewUsersDataSource() datasource.DataSource { return &usersDataSource{} }

type usersModel struct {
	Kind  types.String    `tfsdk:"kind"`
	Users []userDataModel `tfsdk:"users"`
}

func (d *usersDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_users"
}

func (d *usersDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The users and service accounts, optionally of one kind, in username order. Needs an admin.",
		Attributes: map[string]schema.Attribute{
			"kind": schema.StringAttribute{MarkdownDescription: "Only accounts of this kind: `user` or `service`.", Optional: true,
				Validators: []validator.String{stringvalidator.OneOf("user", "service")}},
			"users": schema.ListNestedAttribute{
				MarkdownDescription: "The users.",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: userAttributes(false)},
			},
		},
	}
}

func (d *usersDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m usersModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	all, err := d.client.ListUsers(ctx)
	if err != nil {
		apiError(&resp.Diagnostics, "Listing users", err)
		return
	}
	slices.SortFunc(all, func(a, b apimodel.User) int { return strings.Compare(deref(a.Username), deref(b.Username)) })
	m.Users = []userDataModel{}
	for i := range all {
		u := &all[i]
		if !m.Kind.IsNull() && string(deref(u.Kind)) != m.Kind.ValueString() {
			continue
		}
		m.Users = append(m.Users, userDataFromAPI(u))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// stashyard_group

type groupDataSource struct{ dsBase }

// NewGroupDataSource is the stashyard_group data source.
func NewGroupDataSource() datasource.DataSource { return &groupDataSource{} }

type groupDataModel struct {
	Name                 types.String `tfsdk:"name"`
	Description          types.String `tfsdk:"description"`
	ExternalNames        types.Set    `tfsdk:"external_names"`
	Members              types.Set    `tfsdk:"members"`
	SSOMembers           types.Set    `tfsdk:"sso_members"`
	TokenMaxLifetime     types.String `tfsdk:"token_max_lifetime"`
	TokenDefaultLifetime types.String `tfsdk:"token_default_lifetime"`
}

func (d *groupDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group"
}

func groupAttributes(nameRequired bool) map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"name":                   schema.StringAttribute{MarkdownDescription: "Name.", Required: nameRequired, Computed: !nameRequired},
		"description":            computedStr("Description."),
		"external_names":         computedSet("SSO group names mapped to the group."),
		"members":                computedSet("Members."),
		"sso_members":            computedSet("Members through an SSO group mapping."),
		"token_max_lifetime":     computedStr("Maximum API key lifetime of members, empty if unset."),
		"token_default_lifetime": computedStr("Default API key lifetime of members, empty if unset."),
	}
}

func groupDataFromAPI(g *apimodel.Group) groupDataModel {
	return groupDataModel{
		Name:                 types.StringValue(g.Name),
		Description:          types.StringValue(deref(g.Description)),
		ExternalNames:        setOrEmpty(g.ExternalNames),
		Members:              setOrEmpty(g.Members),
		SSOMembers:           setOrEmpty(g.SsoMembers),
		TokenMaxLifetime:     types.StringValue(deref(g.TokenMaxLifetime)),
		TokenDefaultLifetime: types.StringValue(deref(g.TokenDefaultLifetime)),
	}
}

func (d *groupDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A group. Needs an admin.",
		Attributes:          groupAttributes(true),
	}
}

func (d *groupDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m groupDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	g, err := d.client.GetGroup(ctx, m.Name.ValueString())
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the group", err)
		return
	}
	m = groupDataFromAPI(g)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// stashyard_groups

type groupsDataSource struct{ dsBase }

// NewGroupsDataSource is the stashyard_groups data source.
func NewGroupsDataSource() datasource.DataSource { return &groupsDataSource{} }

type groupsModel struct {
	Groups []groupDataModel `tfsdk:"groups"`
}

func (d *groupsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_groups"
}

func (d *groupsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The groups, in name order. Needs an admin.",
		Attributes: map[string]schema.Attribute{
			"groups": schema.ListNestedAttribute{
				MarkdownDescription: "The groups.",
				Computed:            true,
				NestedObject:        schema.NestedAttributeObject{Attributes: groupAttributes(false)},
			},
		},
	}
}

func (d *groupsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	all, err := d.client.ListGroups(ctx)
	if err != nil {
		apiError(&resp.Diagnostics, "Listing groups", err)
		return
	}
	slices.SortFunc(all, func(a, b apimodel.Group) int { return strings.Compare(a.Name, b.Name) })
	m := groupsModel{Groups: []groupDataModel{}}
	for i := range all {
		m.Groups = append(m.Groups, groupDataFromAPI(&all[i]))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// stashyard_permission

type permissionDataSource struct{ dsBase }

// NewPermissionDataSource is the stashyard_permission data source.
func NewPermissionDataSource() datasource.DataSource { return &permissionDataSource{} }

func (d *permissionDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_permission"
}

func (d *permissionDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A permission target. Needs an admin.",
		Attributes: map[string]schema.Attribute{
			"id":           computedStr("The target name."),
			"name":         schema.StringAttribute{MarkdownDescription: "Name.", Required: true},
			"repositories": computedSet("Repository names or patterns; empty for none."),
			"paths":        computedSet("Artifact path patterns; empty for every path."),
			"builds":       computedSet("Build names or patterns; empty for none."),
			"grants": schema.SetNestedAttribute{
				MarkdownDescription: "Grants.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"user":     computedStr("A username."),
					"group":    computedStr("A group name."),
					"everyone": computedBool("Whether the grant is to every signed-in user."),
					"actions":  computedSet("Actions."),
				}},
			},
		},
	}
}

func (d *permissionDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m permissionModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := d.client.GetPermission(ctx, m.Name.ValueString())
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the permission target", err)
		return
	}
	m, diags := permissionFromAPI(p, nil)
	resp.Diagnostics.Append(diags...)
	for _, s := range []*types.Set{&m.Repositories, &m.Paths, &m.Builds} {
		if s.IsNull() {
			*s = setOrEmpty(nil)
		}
	}
	// Every grant says whether it is to everyone, rather than leaving false unset as the resource does.
	var grants []attr.Value
	for _, g := range m.Grants.Elements() {
		o := g.(types.Object).Attributes()
		if o["everyone"].IsNull() {
			o["everyone"] = types.BoolValue(false)
		}
		v, d := types.ObjectValue(grantAttrTypes, o)
		resp.Diagnostics.Append(d...)
		grants = append(grants, v)
	}
	m.Grants, diags = types.SetValue(types.ObjectType{AttrTypes: grantAttrTypes}, grants)
	resp.Diagnostics.Append(diags...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// stashyard_formats

type formatsDataSource struct{ dsBase }

// NewFormatsDataSource is the stashyard_formats data source.
func NewFormatsDataSource() datasource.DataSource { return &formatsDataSource{} }

type formatsModel struct {
	Names   types.Set     `tfsdk:"names"`
	Formats []formatModel `tfsdk:"formats"`
}

type formatModel struct {
	Name         types.String `tfsdk:"name"`
	Ecosystems   types.List   `tfsdk:"ecosystems"`
	Features     types.List   `tfsdk:"features"`
	UploadKind   types.String `tfsdk:"upload_kind"`
	UploadAccept types.List   `tfsdk:"upload_accept"`
}

func (d *formatsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_formats"
}

func (d *formatsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The package formats the server supports, each described: its OSV ecosystems, the " +
			"format-specific repository settings it has, and how the portal uploads its packages.",
		Attributes: map[string]schema.Attribute{
			"names": schema.SetAttribute{MarkdownDescription: "Describe only these formats; every format if unset.",
				Optional: true, ElementType: types.StringType},
			"formats": schema.ListNestedAttribute{
				MarkdownDescription: "The formats, in the server's order.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"name":          computedStr("Format name, as repositories' `format` takes it."),
					"ecosystems":    computedList("OSV ecosystems its packages are checked against."),
					"features":      computedList("Format-specific repository settings, such as `local.versionPolicy`."),
					"upload_kind":   computedStr("How the portal uploads files: `path`, `post`, or `client` (only the format's client publishes)."),
					"upload_accept": computedList("File extensions the portal accepts; empty for any."),
				}},
			},
		},
	}
}

func (d *formatsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m formatsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	names := deref(stringsOf(ctx, m.Names, &resp.Diagnostics))
	if m.Names.IsNull() {
		info, err := d.client.GetSystemInfo(ctx)
		if err != nil {
			apiError(&resp.Diagnostics, "Reading the system info", err)
			return
		}
		names = info.Formats
	} else {
		slices.Sort(names)
	}
	m.Formats = []formatModel{}
	for _, n := range names {
		f, err := d.client.GetFormat(ctx, n)
		if err != nil {
			apiError(&resp.Diagnostics, "Describing format "+n, err)
			return
		}
		m.Formats = append(m.Formats, formatModel{
			Name:         types.StringValue(f.Name),
			Ecosystems:   listOf(f.Ecosystems),
			Features:     listOf(f.Features),
			UploadKind:   types.StringValue(f.Upload.Kind),
			UploadAccept: listOf(f.Upload.Accept),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// stashyard_system_info

type systemInfoDataSource struct{ dsBase }

// NewSystemInfoDataSource is the stashyard_system_info data source.
func NewSystemInfoDataSource() datasource.DataSource { return &systemInfoDataSource{} }

type systemInfoModel struct {
	Version       types.String `tfsdk:"version"`
	Commit        types.String `tfsdk:"commit"`
	Node          types.String `tfsdk:"node"`
	SchemaVersion types.Int64  `tfsdk:"schema_version"`
	Formats       types.List   `tfsdk:"formats"`
}

func (d *systemInfoDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_system_info"
}

func (d *systemInfoDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The server's version, the node that answered, its database schema version and its formats.",
		Attributes: map[string]schema.Attribute{
			"version":        computedStr("Server version."),
			"commit":         computedStr("Commit the server was built from."),
			"node":           computedStr("The node that answered."),
			"schema_version": schema.Int64Attribute{MarkdownDescription: "Database schema version.", Computed: true},
			"formats":        computedList("Supported package formats."),
		},
	}
}

func (d *systemInfoDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	info, err := d.client.GetSystemInfo(ctx)
	if err != nil {
		apiError(&resp.Diagnostics, "Reading the system info", err)
		return
	}
	m := systemInfoModel{
		Version:       types.StringValue(info.Version),
		Commit:        types.StringValue(info.Commit),
		Node:          types.StringValue(info.Node),
		SchemaVersion: types.Int64Value(info.SchemaVersion),
		Formats:       listOf(info.Formats),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
