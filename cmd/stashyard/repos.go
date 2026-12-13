// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/declarative"
)

const reposUsage = `  repos list [-format json|yaml]
  repos get <name> [-format json|yaml]
  repos create <name> -format <npm|maven|...> -kind <local|remote|virtual> [-upstream <url>] [-members a,b]
               [-description d] [-anonymous-read]
  repos create -f <repository.json|yaml>
  repos update <name> -f <changes.json|yaml>   Merge the file's fields into the repository and save it
  repos delete <name>
  repos usage [<name>] [-format json|yaml]       Storage usage and quota of one repository, or of every one
  repos export [-format yaml|json] [-o <file>]   Every repository as a configuration-as-code document
  repos import -f <document.yaml|json>         Create or replace the document's repositories
`

// serverOwned are fields the server sets: export and update leave them out of what they send back.
var serverOwned = []string{"createdAt", "updatedAt", "passwordSet"}

// adminRepos runs stashyard admin repos <verb>.
func adminRepos(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	if len(args) == 0 {
		return errors.New("usage: stashyard admin repos <list|get|create|update|delete|usage|export|import>; see stashyard admin help")
	}
	verb, rest := args[0], args[1:] //nolint:gosec // G602: len(args) > 0 is checked above.
	fs := flag.NewFlagSet("admin repos "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	var (
		format        = fs.String("format", "", "create: the repository format; list, get, usage, export: json or yaml output")
		kind          = fs.String("kind", "", "create: local, remote or virtual")
		upstream      = fs.String("upstream", "", "create: the upstream URL of a remote repository")
		members       = fs.String("members", "", "create: comma-separated members of a virtual repository")
		description   = fs.String("description", "", "create: description")
		anonymousRead = fs.Bool("anonymous-read", false, "create: let anonymous clients read")
		file          = fs.String("f", "", "create, update, import: JSON or YAML file")
		output        = fs.String("o", "", "export: write to this file instead of standard output")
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
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	name := func() (string, error) {
		if len(positional) != 1 {
			return "", fmt.Errorf("stashyard admin repos %s needs exactly one repository name", verb)
		}
		return url.PathEscape(positional[0]), nil
	}
	write := func(w io.Writer, v any, asYAML bool) error {
		if !asYAML {
			return printJSON(w, v)
		}
		enc := yaml.NewEncoder(w)
		enc.SetIndent(2)
		if err := enc.Encode(v); err != nil {
			return err
		}
		return enc.Close()
	}
	outFormat := func() (bool, error) {
		switch *format {
		case "", "json":
			return false, nil
		case "yaml":
			return true, nil
		}
		return false, fmt.Errorf("-format must be json or yaml, not %q", *format)
	}

	switch verb {
	case "list", "get":
		asYAML, err := outFormat()
		if err != nil {
			return err
		}
		path := "/api/v1/repositories"
		if verb == "get" {
			n, err := name()
			if err != nil {
				return err
			}
			path += "/" + n
		} else if len(positional) > 0 {
			return errors.New("repos list takes no arguments")
		}
		var out any
		if err := c.do(ctx, "GET", path, nil, &out, nil); err != nil {
			return err
		}
		return write(stdout, out, asYAML)
	case "usage":
		asYAML, err := outFormat()
		if err != nil {
			return err
		}
		path := "/api/v1/system/storage"
		if len(positional) > 0 {
			n, err := name()
			if err != nil {
				return err
			}
			path = "/api/v1/repositories/" + n + "/usage"
		}
		var out any
		if err := c.do(ctx, "GET", path, nil, &out, nil); err != nil {
			return err
		}
		return write(stdout, out, asYAML)
	case "create":
		var in map[string]any
		if *file != "" {
			if len(positional) > 0 || *format != "" || *kind != "" {
				return errors.New("repos create takes either -f <file> or a name with -format and -kind")
			}
			if in, err = readObject(*file); err != nil {
				return err
			}
		} else {
			n, err := name()
			if err != nil {
				return err
			}
			if *format == "" || *kind == "" {
				return errors.New("repos create needs -format and -kind (or -f <file>)")
			}
			n, _ = url.PathUnescape(n)
			in = map[string]any{"name": n, "format": *format, "kind": *kind, "description": *description,
				"anonymousRead": *anonymousRead}
			switch *kind {
			case "remote":
				if *upstream == "" {
					return errors.New("a remote repository needs -upstream <url>")
				}
				in["remote"] = map[string]any{"url": *upstream}
			case "virtual":
				in["virtual"] = map[string]any{"members": splitList(*members)}
			}
		}
		var out any
		if err := c.do(ctx, "POST", "/api/v1/repositories", in, &out, nil); err != nil {
			return err
		}
		return printJSON(stdout, out)
	case "update":
		n, err := name()
		if err != nil {
			return err
		}
		if *file == "" {
			return errors.New("repos update needs -f <file> with the fields to change")
		}
		changes, err := readObject(*file)
		if err != nil {
			return err
		}
		var current map[string]any
		if err := c.do(ctx, "GET", "/api/v1/repositories/"+n, nil, &current, nil); err != nil {
			return err
		}
		for _, k := range serverOwned {
			delete(current, k)
		}
		if remote, ok := current["remote"].(map[string]any); ok {
			delete(remote, "passwordSet") // an absent password keeps the stored one
		}
		merged := mergeObjects(current, changes)
		if merged["name"] != current["name"] {
			return errors.New("repos update cannot rename a repository")
		}
		var out any
		if err := c.do(ctx, "PUT", "/api/v1/repositories/"+n, merged, &out, nil); err != nil {
			return err
		}
		return printJSON(stdout, out)
	case "delete":
		n, err := name()
		if err != nil {
			return err
		}
		return c.do(ctx, "DELETE", "/api/v1/repositories/"+n, nil, nil, nil)
	case "export":
		asYAML := *format != "json"
		if *format != "" && *format != "json" && *format != "yaml" {
			return fmt.Errorf("-format must be yaml or json, not %q", *format)
		}
		var list struct {
			Repositories []map[string]any `json:"repositories"`
		}
		if err := c.do(ctx, "GET", "/api/v1/repositories", nil, &list, nil); err != nil {
			return err
		}
		for _, r := range list.Repositories {
			for _, k := range serverOwned {
				delete(r, k)
			}
			if remote, ok := r["remote"].(map[string]any); ok {
				delete(remote, "passwordSet")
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
		if asYAML {
			if _, err := fmt.Fprint(w, "# Stashyard repositories (stashyard admin repos export). Upstream passwords are not\n"+
				"# exported: set them after importing. Apply with stashyard admin repos import -f <file>.\n"); err != nil {
				return err
			}
		}
		return write(w, map[string]any{"repositories": list.Repositories}, asYAML)
	case "import":
		if *file == "" {
			return errors.New("repos import needs -f <file>")
		}
		data, err := os.ReadFile(*file) //nolint:gosec // G304: the user names the file.
		if err != nil {
			return err
		}
		doc, err := declarative.Parse(data)
		if err != nil {
			return fmt.Errorf("%s: %w", *file, err)
		}
		if len(doc.Groups)+len(doc.ServiceAccounts)+len(doc.Permissions)+len(doc.CITrust) > 0 {
			return fmt.Errorf("%s holds more than repositories: apply it with stashyard apply", *file)
		}
		if len(doc.Repositories) == 0 {
			return fmt.Errorf("%s lists no repositories", *file)
		}
		var out any
		if err := c.do(ctx, "POST", "/api/v1/system/apply", map[string]any{"repositories": doc.Repositories}, &out, nil); err != nil {
			return err
		}
		return printJSON(stdout, out)
	}
	return fmt.Errorf("unknown command \"repos %s\"; see stashyard admin help", verb)
}

// readObject reads a JSON or YAML file holding one object.
func readObject(path string) (map[string]any, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user names the file.
	if err != nil {
		return nil, err
	}
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// Round-trip through JSON so nested maps have string keys, as the API expects.
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil || obj == nil {
		return nil, fmt.Errorf("%s: want one object (a repository's fields)", path)
	}
	return obj, nil
}

// mergeObjects returns base with changes merged in: nested objects merge field by field; anything else, lists
// included, replaces the base value; a null removes the field.
func mergeObjects(base, changes map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range changes {
		if v == nil {
			delete(out, k)
			continue
		}
		if cm, ok := v.(map[string]any); ok {
			if bm, ok := out[k].(map[string]any); ok {
				out[k] = mergeObjects(bm, cm)
				continue
			}
		}
		out[k] = v
	}
	return out
}

func splitList(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
