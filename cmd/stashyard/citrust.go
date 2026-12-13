// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/config"
)

const ciTrustUsage = `  ci-trust list [-format json|yaml]       Keyless CI trust rules
  ci-trust get <name> [-format json|yaml]
  ci-trust create <name> -issuer <https URL> -audience <a> -claim <claim=pattern> [-claim ...]
                  -service-account <account> [-repositories a,b] [-read-only] [-token-lifetime 1h]
  ci-trust create -f <rule.json|yaml>
  ci-trust update <name> [-issuer ...] [-audience ...] [-claim ... (replaces every claim)] [-service-account ...]
                  [-repositories a,b] [-read-only=true|false] [-token-lifetime 2h]
  ci-trust update <name> -f <changes.json|yaml>   Merge the file's fields into the rule (a null claim removes it)
  ci-trust delete <name>
`

// claimFlags collects repeated -claim claim=pattern flags.
type claimFlags map[string]string

func (c claimFlags) String() string {
	parts := make([]string, 0, len(c))
	for k, v := range c {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ",")
}

func (c claimFlags) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if k = strings.TrimSpace(k); !ok || k == "" || v == "" {
		return fmt.Errorf("want claim=pattern, such as repository=example-org/example-repo, not %q", s)
	}
	c[k] = v
	return nil
}

// adminCITrust runs stashyard admin ci-trust <verb>.
func adminCITrust(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	if len(args) == 0 {
		return errors.New("usage: stashyard admin ci-trust <list|get|create|update|delete>; see stashyard admin help")
	}
	verb, rest := args[0], args[1:] //nolint:gosec // G602: len(args) > 0 is checked above.
	fs := flag.NewFlagSet("admin ci-trust "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	claims := claimFlags{}
	fs.Var(claims, "claim", "create, update: a claim pattern that must match, as claim=pattern; repeat for more")
	var (
		format         = fs.String("format", "", "list, get: json or yaml output")
		issuer         = fs.String("issuer", "", "create, update: the CI's OIDC issuer, an https URL")
		audience       = fs.String("audience", "", "create, update: the audience the CI's tokens carry")
		serviceAccount = fs.String("service-account", "", "create, update: the service account whose key a job gets")
		repositories   = fs.String("repositories", "", "create, update: comma-separated repositories the key is limited to")
		readOnly       = fs.Bool("read-only", false, "create, update: the key can only read")
		lifetime       = fs.String("token-lifetime", "", "create, update: lifetime of the key, 1m to 12h (default 1h)")
		file           = fs.String("f", "", "create, update: JSON or YAML file")
	)
	var positional []string
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	name := func() (string, error) {
		if len(positional) != 1 {
			return "", fmt.Errorf("stashyard admin ci-trust %s needs exactly one rule name", verb)
		}
		return positional[0], nil
	}
	path := func(n string) string { return "/api/v1/ci-trust/" + url.PathEscape(n) }
	// fromFlags returns the rule fields given as flags.
	fromFlags := func() map[string]any {
		in := map[string]any{}
		if set["issuer"] {
			in["issuer"] = *issuer
		}
		if set["audience"] {
			in["audience"] = *audience
		}
		if set["claim"] {
			in["claims"] = map[string]string(claims)
		}
		if set["service-account"] {
			in["serviceAccount"] = *serviceAccount
		}
		if set["repositories"] {
			in["repositories"] = splitList(*repositories)
		}
		if set["read-only"] {
			in["readOnly"] = *readOnly
		}
		if set["token-lifetime"] {
			in["tokenLifetime"] = *lifetime
		}
		return in
	}
	ruleFlags := []string{"issuer", "audience", "claim", "service-account", "repositories", "read-only", "token-lifetime"}
	anyRuleFlag := func() bool {
		for _, f := range ruleFlags {
			if set[f] {
				return true
			}
		}
		return false
	}
	put := func(n string, in map[string]any) error {
		var out any
		if err := c.do(ctx, "PUT", path(n), in, &out, nil); err != nil {
			return err
		}
		return printJSON(stdout, out)
	}

	switch verb {
	case "list", "get":
		var asYAML bool
		switch *format {
		case "", "json":
		case "yaml":
			asYAML = true
		default:
			return fmt.Errorf("-format must be json or yaml, not %q", *format)
		}
		p := "/api/v1/ci-trust"
		if verb == "get" {
			n, err := name()
			if err != nil {
				return err
			}
			p = path(n)
		} else if len(positional) > 0 {
			return errors.New("ci-trust list takes no arguments")
		}
		var out any
		if err := c.do(ctx, "GET", p, nil, &out, nil); err != nil {
			return err
		}
		if !asYAML {
			return printJSON(stdout, out)
		}
		enc := yaml.NewEncoder(stdout)
		enc.SetIndent(2)
		if err := enc.Encode(out); err != nil {
			return err
		}
		return enc.Close()
	case "create":
		var (
			n  string
			in map[string]any
		)
		if *file != "" {
			if len(positional) > 0 || anyRuleFlag() {
				return errors.New("ci-trust create takes either -f <file> or a name with flags")
			}
			if in, err = readObject(*file); err != nil {
				return err
			}
			n, _ = in["name"].(string)
			if n == "" {
				return fmt.Errorf("%s: the rule needs a name", *file)
			}
		} else {
			if n, err = name(); err != nil {
				return err
			}
			var missing []string
			for _, f := range []string{"issuer", "audience", "claim", "service-account"} {
				if !set[f] {
					missing = append(missing, "-"+f)
				}
			}
			if len(missing) > 0 {
				return fmt.Errorf("ci-trust create needs %s (or -f <file>)", strings.Join(missing, ", "))
			}
			in = fromFlags()
		}
		in["name"] = n
		// The API creates or replaces: refuse to replace a rule by accident.
		err := c.do(ctx, "GET", path(n), nil, nil, nil)
		var ae *apiError
		switch {
		case err == nil:
			return fmt.Errorf("trust rule %s exists; change it with stashyard admin ci-trust update", n)
		case !errors.As(err, &ae) || ae.Status != 404:
			return err
		}
		return put(n, in)
	case "update":
		n, err := name()
		if err != nil {
			return err
		}
		var changes map[string]any
		switch {
		case *file != "" && anyRuleFlag():
			return errors.New("ci-trust update takes either -f <file> or flags, not both")
		case *file != "":
			if changes, err = readObject(*file); err != nil {
				return err
			}
		case anyRuleFlag():
			changes = fromFlags()
		default:
			return errors.New("ci-trust update needs flags or -f <file> with the fields to change")
		}
		var current map[string]any
		if err := c.do(ctx, "GET", path(n), nil, &current, nil); err != nil {
			return err
		}
		for _, k := range serverOwned {
			delete(current, k)
		}
		if _, ok := changes["claims"]; ok && *file == "" {
			delete(current, "claims") // -claim replaces every claim; a file's claims merge
		}
		merged := mergeObjects(current, changes)
		if merged["name"] != current["name"] {
			return errors.New("ci-trust update cannot rename a rule")
		}
		return put(n, merged)
	case "delete":
		n, err := name()
		if err != nil {
			return err
		}
		return c.do(ctx, "DELETE", path(n), nil, nil, nil)
	}
	return fmt.Errorf("unknown command \"ci-trust %s\"; see stashyard admin help", verb)
}
