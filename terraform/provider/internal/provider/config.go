// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

// clientOptions resolves the provider block, with environment variables (getenv) for what it leaves out.
func clientOptions(m providerModel, getenv func(string) string, version string) (client.Options, diag.Diagnostics) {
	var diags diag.Diagnostics
	or := func(v types.String, env string) string {
		if !v.IsNull() && v.ValueString() != "" {
			return v.ValueString()
		}
		return getenv(env)
	}
	opts := client.Options{
		URL:                or(m.URL, EnvURL),
		Token:              or(m.Token, EnvToken),
		Username:           or(m.Username, EnvUsername),
		Password:           or(m.Password, EnvPassword),
		CACertFile:         m.CACertFile.ValueString(),
		InsecureSkipVerify: m.InsecureSkipVerify.ValueBool(),
		MaxRetries:         DefaultMaxRetries,
		UserAgent:          "terraform-provider-stashyard/" + version,
	}
	if opts.URL == "" {
		diags.AddAttributeError(path.Root("url"), "Missing server URL",
			"Set url in the provider block or the "+EnvURL+" environment variable.")
	}
	// A token in the configuration wins over a username from the environment, and the other way round.
	if !m.Token.IsNull() && m.Username.IsNull() {
		opts.Username, opts.Password = "", ""
	}
	if !m.Username.IsNull() && m.Token.IsNull() {
		opts.Token = ""
	}
	switch {
	case opts.Token != "" && opts.Username != "":
		diags.AddAttributeError(path.Root("token"), "Conflicting credentials",
			"Set token, or username and password, not both (in the provider block or the environment).")
	case opts.Token == "" && opts.Username == "":
		diags.AddAttributeError(path.Root("token"), "Missing credentials",
			"Set token ("+EnvToken+"), or username and password ("+EnvUsername+", "+EnvPassword+").")
	case opts.Username != "" && opts.Password == "":
		diags.AddAttributeError(path.Root("password"), "Missing password",
			"username needs password (or "+EnvPassword+").")
	}
	if !m.Timeout.IsNull() {
		d, err := time.ParseDuration(m.Timeout.ValueString())
		if err != nil || d <= 0 {
			diags.AddAttributeError(path.Root("timeout"), "Invalid timeout", "timeout must be a positive Go duration such as 30s.")
		}
		opts.Timeout = d
	}
	if !m.MaxRetries.IsNull() {
		if n := m.MaxRetries.ValueInt64(); n < 0 || n > 100 {
			diags.AddAttributeError(path.Root("max_retries"), "Invalid max_retries", "max_retries must be 0-100.")
		} else {
			opts.MaxRetries = int(n)
		}
	}
	return opts, diags
}
