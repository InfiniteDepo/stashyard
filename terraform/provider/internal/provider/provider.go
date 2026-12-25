// SPDX-License-Identifier: Apache-2.0

// Package provider is the Stashyard Terraform and OpenTofu provider: resources and data sources for repositories,
// users, groups, permission targets, API keys, webhooks, keyless CI trust rules, vulnerability exceptions and
// run-time settings, over the Stashyard REST API.
package provider

import (
	"context"
	"os"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

// Environment variables the provider block falls back to.
const (
	EnvURL      = "STASHYARD_URL"
	EnvToken    = "STASHYARD_TOKEN"
	EnvUsername = "STASHYARD_USERNAME"
	EnvPassword = "STASHYARD_PASSWORD" //nolint:gosec // G101: the name of the variable, not a credential
)

// DefaultMaxRetries is how many times a request answered with 429 (or 503, except creates) is retried by default.
const DefaultMaxRetries = 5

var _ provider.Provider = (*stashyardProvider)(nil)

type stashyardProvider struct {
	version string
}

// New returns the provider factory for providerserver.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &stashyardProvider{version: version} }
}

type providerModel struct {
	URL                types.String `tfsdk:"url"`
	Token              types.String `tfsdk:"token"`
	Username           types.String `tfsdk:"username"`
	Password           types.String `tfsdk:"password"`
	CACertFile         types.String `tfsdk:"ca_cert_file"`
	InsecureSkipVerify types.Bool   `tfsdk:"insecure_skip_verify"`
	Timeout            types.String `tfsdk:"timeout"`
	MaxRetries         types.Int64  `tfsdk:"max_retries"`
}

func (p *stashyardProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "stashyard"
	resp.Version = p.version
}

func (p *stashyardProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a [Stashyard](https://github.com/InfiniteDepo/stashyard) artifact repository " +
			"server through its REST API: repositories, users, groups, permission targets, API keys, webhooks, " +
			"keyless CI trust rules, vulnerability exceptions and run-time settings.\n\n" +
			"Authenticate with an API key (`token`) or a username and password. Most resources need an admin.",
		Attributes: map[string]schema.Attribute{
			"url": schema.StringAttribute{
				MarkdownDescription: "Base URL of the server, such as `https://registry.example.org`. Defaults to the `" + EnvURL + "` environment variable.",
				Optional:            true,
			},
			"token": schema.StringAttribute{
				MarkdownDescription: "An API key (`sy_...`), sent as a bearer token. Defaults to the `" + EnvToken + "` environment variable. Set `token`, or `username` and `password`.",
				Optional:            true,
				Sensitive:           true,
			},
			"username": schema.StringAttribute{
				MarkdownDescription: "A local or LDAP username, with `password` (HTTP basic auth). Defaults to the `" + EnvUsername + "` environment variable.",
				Optional:            true,
			},
			"password": schema.StringAttribute{
				MarkdownDescription: "The password of `username`. Defaults to the `" + EnvPassword + "` environment variable.",
				Optional:            true,
				Sensitive:           true,
			},
			"ca_cert_file": schema.StringAttribute{
				MarkdownDescription: "A PEM file of CA certificates to trust besides the system's, for a server with a private CA.",
				Optional:            true,
			},
			"insecure_skip_verify": schema.BoolAttribute{
				MarkdownDescription: "Skip TLS certificate verification. Off by default; for testing only.",
				Optional:            true,
			},
			"timeout": schema.StringAttribute{
				MarkdownDescription: "Timeout of each HTTP request, a Go duration such as `30s`. Default `60s`.",
				Optional:            true,
			},
			"max_retries": schema.Int64Attribute{
				MarkdownDescription: "How many times a request answered with 429, or with 503 or no connection when it is not a create, is retried (honouring `Retry-After`). Default " + strconv.Itoa(DefaultMaxRetries) + ".",
				Optional:            true,
			},
		},
	}
}

func (p *stashyardProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for name, v := range map[string]types.String{"url": m.URL, "token": m.Token, "username": m.Username,
		"password": m.Password, "ca_cert_file": m.CACertFile, "timeout": m.Timeout} {
		if v.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Unknown provider setting",
				"The provider cannot be configured with a value known only after apply. Set it statically or with an environment variable.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	opts, diags := clientOptions(m, os.Getenv, p.version)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := client.New(opts)
	if err != nil {
		resp.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}
	resp.DataSourceData = c
	resp.ResourceData = c
}

func (p *stashyardProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewRepositoryResource,
		NewUserResource,
		NewGroupResource,
		NewPermissionResource,
		NewAPITokenResource,
		NewServiceAccountTokenResource,
		NewWebhookResource,
		NewCITrustResource,
		NewVulnerabilityExceptionResource,
		NewSettingResource,
	}
}

func (p *stashyardProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewRepositoryDataSource,
		NewRepositoriesDataSource,
		NewUserDataSource,
		NewUsersDataSource,
		NewGroupDataSource,
		NewGroupsDataSource,
		NewPermissionDataSource,
		NewFormatsDataSource,
		NewSystemInfoDataSource,
	}
}
