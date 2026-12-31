// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"

	"github.com/infinitedepo/stashyard/internal/artifactoryimport"
	"github.com/infinitedepo/stashyard/internal/config"
)

const artifactoryImportUsage = `  artifactory-import -url <Artifactory base URL> -token-file <file> [-dry-run]
                                  Create the repositories, users, groups and permission targets of an Artifactory
                                  instance here; configuration only, no artifacts (docs/how-to/artifactory-import.md)
`

// adminArtifactoryImport runs stashyard admin artifactory-import: it reads an Artifactory instance's configuration
// and creates the matching objects through this server's REST API.
func adminArtifactoryImport(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	fs := flag.NewFlagSet("admin artifactory-import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	// -url and -token name Artifactory here, so the Stashyard server has flags of its own.
	cf := clientFlags{
		url:   fs.String("stashyard-url", "", "Stashyard server URL (env: STASHYARD_URL; default: saved by stashyard login)"),
		token: fs.String("stashyard-token", "", "Stashyard API key of an admin (env: STASHYARD_TOKEN; default: saved by stashyard login)"),
	}
	var (
		artURL    = fs.String("url", "", "Artifactory base URL, e.g. https://artifactory.example.com/artifactory")
		tokenFile = fs.String("token-file", "", "file holding an Artifactory admin's access token (or API key); never printed")
		dryRun    = fs.Bool("dry-run", false, "print the plan (create, update, unchanged, unmapped) and change nothing")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *artURL == "" || *tokenFile == "" {
		return errors.New("usage: stashyard admin artifactory-import -url <Artifactory base URL> -token-file <file> [-dry-run]")
	}
	token, err := artifactoryimport.ReadToken(*tokenFile)
	if err != nil {
		return err
	}
	// Nothing below prints the token; this keeps it out of the output even if a message were to quote it.
	stdout, stderr = redacting(stdout, token), redacting(stderr, token)
	src, err := artifactoryimport.NewSource(*artURL, token, nil)
	if err != nil {
		return err
	}
	if u, err := url.Parse(src.Base()); err == nil && u.Scheme == "http" && !loopback(u.Hostname()) {
		_, _ = fmt.Fprintf(stderr, "warning: %s is not https: the Artifactory token crosses the network unencrypted\n", src.Base())
	}
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	snap, err := src.Read(ctx)
	if err != nil {
		return err
	}
	api := apiClient{c}
	plan, err := artifactoryimport.NewPlan(ctx, api, snap)
	if err != nil {
		return err
	}
	if *dryRun {
		_, _ = fmt.Fprintf(stdout, "Plan for importing %s into %s (dry run):\n\n", src.Base(), c.base)
		plan.Print(stdout, true)
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "Importing %s into %s:\n\n", src.Base(), c.base)
	applyErr := plan.Apply(ctx, api)
	plan.Print(stdout, false)
	return applyErr
}

// apiClient is the REST client as the importer's API.
type apiClient struct{ c *client }

func (a apiClient) Do(ctx context.Context, method, path string, body, out any) error {
	return a.c.do(ctx, method, path, body, out, nil)
}

// redactor replaces a secret in what it writes.
type redactor struct {
	w      io.Writer
	secret []byte
}

func redacting(w io.Writer, secret string) io.Writer { return &redactor{w: w, secret: []byte(secret)} }

func (r *redactor) Write(p []byte) (int, error) {
	if bytes.Contains(p, r.secret) {
		if _, err := r.w.Write(bytes.ReplaceAll(p, r.secret, []byte("[redacted]"))); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return r.w.Write(p)
}
