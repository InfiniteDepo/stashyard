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
	"strings"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/iam"
)

const adminUsage = `Usage: stashyard admin <command> [flags] [args]

Commands (through the REST API, as the signed-in user or -token):
  users list
  users get <name>
  users create <name> [-admin] [-password-stdin] [-service -owner-group <group>] [-display-name <n>] [-email <e>]
  users disable <name> | enable <name> | delete <name>
  users permissions <name>        Effective permissions of a user and the grants behind them
  groups list | get <name> | delete <name>
  groups put <name> [-members a,b] [-external-names x,y] [-description d] [-token-max-lifetime 90d]
  permissions list | get <name> | delete <name>
  permissions put -f <target.json|yaml>
  tokens list [-owner <user>] [-expiring-within 30d] [-q <name>]
  tokens revoke <id>
  audit [-actor <a>] [-action <a>] [-since <RFC3339>] [-format json|csv|jsonl]

Break-glass (directly against the database, using the node configuration):
  reset-password <user>           Set a local user's password (read from stdin), enable it and make it an admin

Client commands take -url and -token (env STASHYARD_URL, STASHYARD_TOKEN), defaulting to ` + "`stashyard login`" + `.
`

func admin(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stdout, adminUsage)
		return errors.New("missing command")
	}
	resource, rest := args[0], args[1:] //nolint:gosec // G602: len(args) > 0 is checked above.
	switch resource {
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, adminUsage)
		return nil
	case "reset-password":
		return resetPassword(ctx, rest, stdout, stderr, lookup)
	}
	verb := ""
	if resource != "audit" {
		if len(rest) == 0 {
			return fmt.Errorf("usage: stashyard admin %s <verb>; see stashyard admin help", resource)
		}
		verb, rest = rest[0], rest[1:] //nolint:gosec // G602: len(rest) > 0 is checked above.
	}
	fs := flag.NewFlagSet("admin "+resource+" "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	var (
		isAdmin       = fs.Bool("admin", false, "users create: make the user an admin")
		pwStdin       = fs.Bool("password-stdin", false, "users create: read the password from stdin")
		service       = fs.Bool("service", false, "users create: create a service account")
		ownerGroup    = fs.String("owner-group", "", "users create: the group owning the service account")
		displayName   = fs.String("display-name", "", "users create: display name")
		email         = fs.String("email", "", "users create: email address")
		members       = fs.String("members", "", "groups put: comma-separated usernames")
		externalNames = fs.String("external-names", "", "groups put: comma-separated SSO group names or ids")
		description   = fs.String("description", "", "groups put: description")
		maxLifetime   = fs.String("token-max-lifetime", "", "groups put: maximum API key lifetime for members, e.g. 730d")
		file          = fs.String("f", "", "permissions put: JSON or YAML file with the permission target")
		owner         = fs.String("owner", "", "tokens list: only keys of this user")
		expiring      = fs.String("expiring-within", "", "tokens list: only keys expiring within this duration, e.g. 30d")
		query         = fs.String("q", "", "tokens list: name contains")
		actor         = fs.String("actor", "", "audit: only this actor")
		action        = fs.String("action", "", "audit: only this action or action prefix, e.g. token")
		since         = fs.String("since", "", "audit: entries at or after this RFC 3339 time")
		format        = fs.String("format", "json", "audit: json, csv or jsonl")
	)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	arg := func() (string, error) {
		if fs.NArg() != 1 {
			return "", fmt.Errorf("stashyard admin %s %s needs exactly one name", resource, verb)
		}
		return url.PathEscape(fs.Arg(0)), nil
	}
	show := func(method, path string, body any) error {
		var out any
		if err := c.do(ctx, method, path, body, &out, nil); err != nil {
			return err
		}
		if out == nil {
			return nil
		}
		return printJSON(stdout, out)
	}
	split := func(s string) []string {
		out := []string{}
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}

	switch resource + " " + verb {
	case "users list":
		return show("GET", "/api/v1/users", nil)
	case "users get", "users permissions", "users disable", "users enable", "users delete":
		name, err := arg()
		if err != nil {
			return err
		}
		switch verb {
		case "get":
			return show("GET", "/api/v1/users/"+name, nil)
		case "permissions":
			return show("GET", "/api/v1/users/"+name+"/permissions", nil)
		case "disable", "enable":
			return show("PATCH", "/api/v1/users/"+name, map[string]bool{"disabled": verb == "disable"})
		default:
			return show("DELETE", "/api/v1/users/"+name, nil)
		}
	case "users create":
		if fs.NArg() != 1 {
			return errors.New("users create needs a username")
		}
		in := map[string]any{"username": fs.Arg(0), "admin": *isAdmin, "displayName": *displayName, "email": *email}
		if *service {
			in["kind"] = "service"
			in["ownerGroup"] = *ownerGroup
		}
		if *pwStdin {
			pw, err := readSecret("Password: ", stderr)
			if err != nil {
				return err
			}
			in["password"] = pw
		}
		return show("POST", "/api/v1/users", in)
	case "groups list":
		return show("GET", "/api/v1/groups", nil)
	case "groups get", "groups delete":
		name, err := arg()
		if err != nil {
			return err
		}
		if verb == "get" {
			return show("GET", "/api/v1/groups/"+name, nil)
		}
		return show("DELETE", "/api/v1/groups/"+name, nil)
	case "groups put":
		name, err := arg()
		if err != nil {
			return err
		}
		in := map[string]any{"description": *description, "members": split(*members), "externalNames": split(*externalNames)}
		if *maxLifetime != "" {
			in["tokenMaxLifetime"] = *maxLifetime
		}
		err = show("PUT", "/api/v1/groups/"+name, in)
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 404 {
			in["name"] = fs.Arg(0)
			return show("POST", "/api/v1/groups", in)
		}
		return err
	case "permissions list":
		return show("GET", "/api/v1/permissions", nil)
	case "permissions get", "permissions delete":
		name, err := arg()
		if err != nil {
			return err
		}
		if verb == "get" {
			return show("GET", "/api/v1/permissions/"+name, nil)
		}
		return show("DELETE", "/api/v1/permissions/"+name, nil)
	case "permissions put":
		if *file == "" {
			return errors.New("permissions put needs -f <file>")
		}
		data, err := os.ReadFile(*file) //nolint:gosec // G304: the user names the file.
		if err != nil {
			return err
		}
		// Reuse config as code, which accepts YAML or JSON and creates or replaces.
		doc := append([]byte("permissions:\n  - "), indentYAML(data)...)
		return show("POST", "/api/v1/system/apply", doc)
	case "tokens list":
		q := url.Values{}
		for k, v := range map[string]string{"owner": *owner, "expiringWithin": *expiring, "q": *query} {
			if v != "" {
				q.Set(k, v)
			}
		}
		return show("GET", "/api/v1/admin/tokens?"+q.Encode(), nil)
	case "tokens revoke":
		id, err := arg()
		if err != nil {
			return err
		}
		return show("DELETE", "/api/v1/tokens/"+id, nil)
	case "audit ":
		q := url.Values{"format": {*format}}
		for k, v := range map[string]string{"actor": *actor, "action": *action, "since": *since} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if *format == "json" {
			return show("GET", "/api/v1/audit?"+q.Encode(), nil)
		}
		return c.do(ctx, "GET", "/api/v1/audit?"+q.Encode(), nil, nil, stdout)
	}
	return fmt.Errorf("unknown admin command %q; see stashyard admin help", strings.TrimSpace(resource+" "+verb))
}

// indentYAML indents a YAML or JSON object so it can follow "  - " in a list. JSON is valid YAML.
func indentYAML(b []byte) []byte {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := 1; i < len(lines); i++ {
		lines[i] = "    " + lines[i]
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// resetPassword is break-glass access: it works with the database alone, without a running node or an API key.
func resetPassword(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	cfg, _, rest, err := setup("admin reset-password", args, stderr, lookup)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: stashyard admin reset-password <user> (password on stdin)")
	}
	pw, err := readSecret("New password: ", stderr)
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer pool.Close()
	store := iam.NewStore(pool, nil)
	u, err := store.GetUser(ctx, rest[0])
	if errors.Is(err, iam.ErrNotFound) {
		u, err = store.CreateUser(ctx, iam.NewUser{Username: rest[0], Password: pw, Admin: true})
		if err == nil {
			_, _ = fmt.Fprintf(stdout, "created admin %s\n", u.Username)
		}
		return err
	}
	if err != nil {
		return err
	}
	if err := store.SetPassword(ctx, u.Username, pw); err != nil {
		return err
	}
	t, f := true, false
	if _, err := store.UpdateUser(ctx, u.Username, iam.UserPatch{Admin: &t, Disabled: &f}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "reset the password of %s; it is an enabled admin\n", u.Username)
	return nil
}

// apply sends a configuration-as-code file to the server.
func apply(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	file := fs.String("f", "", "YAML or JSON file with groups, service accounts, repositories, permissions and ciTrust")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("usage: stashyard apply -f <file>")
	}
	data, err := os.ReadFile(*file) //nolint:gosec // G304: the user names the file.
	if err != nil {
		return err
	}
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	var out any
	if err := c.do(ctx, "POST", "/api/v1/system/apply", data, &out, nil); err != nil {
		return err
	}
	return printJSON(stdout, out)
}
