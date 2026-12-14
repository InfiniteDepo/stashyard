// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/config"
)

const exportUsage = `  export [-only users,groups,...] [-format yaml|json] [-o <file>]
                                  Users, service accounts, groups, repositories, permission targets, ciTrust
                                  rules and artifact properties as one configuration-as-code document,
                                  without secrets
  import -f <document.yaml|json>  Create or replace the document's objects (as stashyard apply)
`

// exportSections are the document's sections in the order an export writes them.
var exportSections = []string{"users", "serviceAccounts", "groups", "repositories", "permissions", "ciTrust",
	"artifactProperties"}

// adminExport runs stashyard admin export: everything configuration as code can apply, read through the REST API.
// It carries no secret: no password or password hash, API key or upstream password (the API returns none).
func adminExport(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	fs := flag.NewFlagSet("admin export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	only := fs.String("only", "", "comma-separated sections to export: "+strings.Join(exportSections, ", "))
	format := fs.String("format", "yaml", "yaml or json")
	output := fs.String("o", "", "write to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("admin export takes no arguments")
	}
	if *format != "yaml" && *format != "json" {
		return fmt.Errorf("-format must be yaml or json, not %q", *format)
	}
	sections := exportSections
	if *only != "" {
		sections = splitList(*only)
		for _, s := range sections {
			if !slices.Contains(exportSections, s) {
				return fmt.Errorf("-only: unknown section %q; want %s", s, strings.Join(exportSections, ", "))
			}
		}
	}
	want := func(s string) bool { return slices.Contains(sections, s) }
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	list := func(path, key string) ([]map[string]any, error) {
		var out map[string][]map[string]any
		if err := c.do(ctx, "GET", path, nil, &out, nil); err != nil {
			return nil, err
		}
		items := out[key]
		for _, it := range items {
			delete(it, "createdAt")
			delete(it, "updatedAt")
		}
		return items, nil
	}
	doc := yaml.Node{Kind: yaml.MappingNode}
	add := func(key string, v any) error {
		var n yaml.Node
		if err := n.Encode(v); err != nil {
			return err
		}
		doc.Content = append(doc.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, &n)
		return nil
	}
	jsonDoc := map[string]any{}
	section := func(key string, v any) error {
		jsonDoc[key] = v
		return add(key, v)
	}

	if want("users") || want("serviceAccounts") {
		users, err := list("/api/v1/users", "users")
		if err != nil {
			return err
		}
		people, accounts := []map[string]any{}, []map[string]any{}
		for _, u := range users {
			if u["kind"] == "service" {
				accounts = append(accounts, pick(u, map[string]string{"username": "name", "displayName": "displayName",
					"ownerGroup": "ownerGroup", "disabled": "disabled"}))
				continue
			}
			if u["source"] != "local" && u["externalId"] == nil {
				// Provisioned by SCIM and not signed in yet: SCIM provisions them on the other server too.
				continue
			}
			p := pick(u, map[string]string{"username": "username", "displayName": "displayName", "email": "email",
				"source": "source", "externalId": "externalId", "admin": "admin", "disabled": "disabled"})
			if p["source"] == "local" {
				delete(p, "source")
			}
			people = append(people, p)
		}
		if want("users") {
			if err := section("users", people); err != nil {
				return err
			}
		}
		if want("serviceAccounts") {
			if err := section("serviceAccounts", accounts); err != nil {
				return err
			}
		}
	}
	if want("groups") {
		groups, err := list("/api/v1/groups", "groups")
		if err != nil {
			return err
		}
		for _, g := range groups {
			delete(g, "ssoMembers")  // set at each sign-in from the provider's claims
			delete(g, "scimMembers") // set by the SCIM client
			if l, ok := g["scim"].(map[string]any); ok {
				// The link, without what the SCIM client set: the group is linked, not created, on import.
				g["scim"] = map[string]any{"provider": l["provider"], "displayName": l["displayName"]}
			}
		}
		if err := section("groups", groups); err != nil {
			return err
		}
	}
	if want("repositories") {
		repos, err := list("/api/v1/repositories", "repositories")
		if err != nil {
			return err
		}
		for _, r := range repos {
			for _, k := range serverOwned {
				delete(r, k)
			}
			if remote, ok := r["remote"].(map[string]any); ok {
				delete(remote, "passwordSet")
			}
		}
		if err := section("repositories", repos); err != nil {
			return err
		}
	}
	if want("permissions") {
		targets, err := list("/api/v1/permissions", "permissions")
		if err != nil {
			return err
		}
		if err := section("permissions", targets); err != nil {
			return err
		}
	}
	if want("ciTrust") {
		rules, err := list("/api/v1/ci-trust", "rules")
		if err != nil {
			return err
		}
		if err := section("ciTrust", rules); err != nil {
			return err
		}
	}

	if want("artifactProperties") {
		props, err := exportProperties(ctx, c)
		if err != nil {
			return err
		}
		if err := section("artifactProperties", props); err != nil {
			return err
		}
	}

	w := stdout
	if *output != "" {
		f, err := os.Create(*output) //nolint:gosec // G304: the user names the file.
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	if *format == "json" {
		return printJSON(w, jsonDoc)
	}
	if _, err := fmt.Fprint(w, "# Stashyard configuration (stashyard admin export). It holds no secrets: local users\n"+
		"# have no password until an admin sets one, and upstream passwords are not exported.\n"+
		"# Apply it with stashyard admin import -f <file> (or stashyard apply -f <file>).\n"); err != nil {
		return err
	}
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	return enc.Close()
}

// pick copies the fields of m named in fields, renamed to their values, leaving out empty strings and false.
func pick(m map[string]any, fields map[string]string) map[string]any {
	out := map[string]any{}
	for from, to := range fields {
		switch v := m[from].(type) {
		case nil:
		case string:
			if v != "" {
				out[to] = v
			}
		case bool:
			if v {
				out[to] = v
			}
		default:
			out[to] = v
		}
	}
	return out
}

// exportProperties reads the properties of every artifact that has some, in every local and remote repository.
func exportProperties(ctx context.Context, c *client) ([]map[string]any, error) {
	var repos struct {
		Repositories []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"repositories"`
	}
	if err := c.do(ctx, "GET", "/api/v1/repositories", nil, &repos, nil); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, r := range repos.Repositories {
		if r.Kind == "virtual" {
			continue
		}
		after := ""
		for {
			var page struct {
				Items []struct {
					Path       string            `json:"path"`
					Properties map[string]string `json:"properties"`
				} `json:"items"`
				Next string `json:"next"`
			}
			q := url.Values{"limit": {"1000"}}
			if after != "" {
				q.Set("after", after)
			}
			if err := c.do(ctx, "GET", "/api/v1/repositories/"+url.PathEscape(r.Name)+"/properties?"+q.Encode(), nil, &page, nil); err != nil {
				return nil, err
			}
			for _, it := range page.Items {
				out = append(out, map[string]any{"repository": r.Name, "path": it.Path, "properties": it.Properties})
			}
			if page.Next == "" {
				break
			}
			after = page.Next
		}
	}
	return out, nil
}
