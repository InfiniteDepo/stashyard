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

	"github.com/infinitedepo/stashyard/internal/config"
)

const buildUsage = `Usage: stashyard build <command> [flags] [args]

Record what a CI build produced and consumed, and promote its artifacts (through the REST API):
  build record <name> <number> [-f build.json|yaml] [-artifact repo:path]... [-property key=value]...
               [-vcs-revision r] [-vcs-url u] [-ci-url u] [-close]
  build add <name> <number> [-f contents.json|yaml] [-artifact repo:path]...   Add to an open build
  build close <name> <number>
  build get <name> <number>
  build list [-name n] [-limit N] [-before next]
  build promote <name> <number> -target <repository> -status <status> [-move] [-comment c]
  build delete <name> <number>

The file holds fields of the API's request body (artifacts with digests, dependencies, startedAt, ...); flags add
to it. Client flags -url and -token (env STASHYARD_URL, STASHYARD_TOKEN) default to ` + "`stashyard login`" + `.
`

// listFlag collects a repeatable flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func build(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stdout, buildUsage)
		return errors.New("missing command")
	}
	verb, rest := args[0], args[1:] //nolint:gosec // G602: len(args) > 0 is checked above.
	if verb == "help" || verb == "-h" || verb == "--help" {
		_, _ = fmt.Fprint(stdout, buildUsage)
		return nil
	}
	fs := flag.NewFlagSet("build "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	var artifacts, properties listFlag
	fs.Var(&artifacts, "artifact", "record, add: an artifact the build produced, as repository:path (repeatable)")
	fs.Var(&properties, "property", "record: a property, as key=value (repeatable)")
	var (
		file        = fs.String("f", "", "record, add: JSON or YAML file with fields of the request body")
		vcsRevision = fs.String("vcs-revision", "", "record: the commit built")
		vcsURL      = fs.String("vcs-url", "", "record: the repository URL")
		ciURL       = fs.String("ci-url", "", "record: the CI run URL")
		closeNow    = fs.Bool("close", false, "record: close the build at once")
		name        = fs.String("name", "", "list: only builds of this name")
		limit       = fs.Int("limit", 0, "list: at most this many builds")
		before      = fs.String("before", "", "list: the next page, from a previous page's next")
		target      = fs.String("target", "", "promote: the target repository")
		status      = fs.String("status", "", "promote: the status to record, e.g. staged or released")
		move        = fs.Bool("move", false, "promote: move the artifacts instead of copying them")
		comment     = fs.String("comment", "", "promote: a comment for the record")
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
	if verb == "list" {
		if len(positional) > 0 {
			return errors.New("build list takes no arguments")
		}
		q := url.Values{}
		if *name != "" {
			q.Set("name", *name)
		}
		if *limit > 0 {
			q.Set("limit", fmt.Sprint(*limit))
		}
		if *before != "" {
			q.Set("before", *before)
		}
		var out any
		if err := c.do(ctx, "GET", "/api/v1/builds?"+q.Encode(), nil, &out, nil); err != nil {
			return err
		}
		return printJSON(stdout, out)
	}
	if len(positional) != 2 {
		return fmt.Errorf("stashyard build %s needs a build name and number; see stashyard build help", verb)
	}
	path := "/api/v1/builds/" + url.PathEscape(positional[0]) + "/" + url.PathEscape(positional[1])
	// body reads the file, if any, and adds the artifacts given as flags.
	body := func() (map[string]any, error) {
		obj := map[string]any{}
		if *file != "" {
			var err error
			if obj, err = readObject(*file); err != nil {
				return nil, err
			}
		}
		if len(artifacts) > 0 {
			list, _ := obj["artifacts"].([]any)
			for _, a := range artifacts {
				repo, p, ok := strings.Cut(a, ":")
				if !ok || repo == "" || p == "" {
					return nil, fmt.Errorf("-artifact %q: want repository:path", a)
				}
				list = append(list, map[string]any{"repository": repo, "path": p})
			}
			obj["artifacts"] = list
		}
		return obj, nil
	}
	var out any
	switch verb {
	case "record":
		obj, err := body()
		if err != nil {
			return err
		}
		obj["name"], obj["number"] = positional[0], positional[1]
		for k, v := range map[string]string{"vcsRevision": *vcsRevision, "vcsUrl": *vcsURL, "ciUrl": *ciURL} {
			if v != "" {
				obj[k] = v
			}
		}
		if len(properties) > 0 {
			props, _ := obj["properties"].(map[string]any)
			if props == nil {
				props = map[string]any{}
			}
			for _, p := range properties {
				k, v, ok := strings.Cut(p, "=")
				if !ok || k == "" {
					return fmt.Errorf("-property %q: want key=value", p)
				}
				props[k] = v
			}
			obj["properties"] = props
		}
		if *closeNow {
			obj["close"] = true
		}
		if err := c.do(ctx, "POST", "/api/v1/builds", obj, &out, nil); err != nil {
			return err
		}
	case "add":
		obj, err := body()
		if err != nil {
			return err
		}
		if err := c.do(ctx, "POST", path+"/artifacts", obj, &out, nil); err != nil {
			return err
		}
	case "close":
		err = c.do(ctx, "POST", path+"/close", nil, &out, nil)
	case "get":
		err = c.do(ctx, "GET", path, nil, &out, nil)
	case "promote":
		if *target == "" || *status == "" {
			return errors.New("build promote needs -target and -status")
		}
		mode := "copy"
		if *move {
			mode = "move"
		}
		err = c.do(ctx, "POST", path+"/promote", map[string]string{"target": *target, "status": *status, "mode": mode,
			"comment": *comment}, &out, nil)
	case "delete":
		if err := c.do(ctx, "DELETE", path, nil, nil, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "deleted build %s #%s\n", positional[0], positional[1])
		return err
	default:
		return fmt.Errorf("unknown command %q; see stashyard build help", verb)
	}
	if err != nil {
		return err
	}
	return printJSON(stdout, out)
}
