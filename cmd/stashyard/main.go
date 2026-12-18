// SPDX-License-Identifier: Apache-2.0

// Command stashyard is the Stashyard server and CLI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/logging"
	"github.com/infinitedepo/stashyard/internal/tracing"
)

const usage = `Usage: stashyard <command> [flags]

Commands:
  serve                 Run a Stashyard node
  migrate [up]          Apply pending database migrations
  migrate down <ver>    Revert migrations down to version <ver>
  migrate status        Print the database schema version
  health [-url <url>]   Exit 0 if the node at <url> is ready (for container health checks)
  login                 Sign in to a server and save an API key for the commands below
  admin <command>       Manage repositories, users, groups, permissions, keys and the audit log (stashyard admin help)
  build <command>       Record build info and promote builds (stashyard build help)
  apply -f <file>       Apply a configuration-as-code file (users, groups, repositories, permissions)
  version               Print version information
  help                  Show this help

Server commands read their configuration from -config <file> (or STASHYARD_CONFIG) and STASHYARD_* variables.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}

// run is main without process globals, so it can be tested. It returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) int {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = serve(ctx, args[1:], stderr, lookup)
	case "migrate":
		err = migrate(ctx, args[1:], stdout, stderr, lookup)
	case "health":
		err = health(ctx, args[1:], stderr)
	case "login":
		err = login(ctx, args[1:], stdout, stderr, lookup)
	case "admin":
		err = admin(ctx, args[1:], stdout, stderr, lookup)
	case "build":
		err = build(ctx, args[1:], stdout, stderr, lookup)
	case "apply":
		err = apply(ctx, args[1:], stdout, stderr, lookup)
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, buildinfo.String())
		return 0
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "stashyard: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "stashyard %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

// setup parses the common flags and loads the configuration and logger.
func setup(name string, args []string, stderr io.Writer, lookup config.LookupEnv) (config.Config, *slog.Logger, []string, error) {
	return setupWith(name, args, stderr, lookup, nil)
}

// setupWith is setup with more flags, which define adds to the flag set.
func setupWith(name string, args []string, stderr io.Writer, lookup config.LookupEnv, define func(*flag.FlagSet)) (config.Config, *slog.Logger, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to a YAML config file (env: STASHYARD_CONFIG)")
	if define != nil {
		define(fs)
	}
	if err := fs.Parse(args); err != nil {
		return config.Config{}, nil, nil, err
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if *configPath == "" {
		*configPath, _ = lookup(config.EnvPrefix + "CONFIG")
	}
	cfg, err := config.Load(*configPath, lookup)
	if err != nil {
		return config.Config{}, nil, nil, err
	}
	log, err := logging.New(stderr, cfg.Log.Level, cfg.Log.Format)
	if err != nil {
		return config.Config{}, nil, nil, err
	}
	return cfg, log.With("node", cfg.Node.ID), fs.Args(), nil
}

func serve(ctx context.Context, args []string, stderr io.Writer, lookup config.LookupEnv) error {
	cfg, log, rest, err := setup("serve", args, stderr, lookup)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if tracing.Enabled(tracing.LookupEnv(lookup)) {
		shutdown, err := tracing.Setup(ctx, cfg.Node.ID, log)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("tracing: %w", err)
		}
		defer func() {
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := shutdown(c); err != nil {
				log.Warn("flush traces", "err", err)
			}
		}()
		cfg.Tracing = true
	}
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		_ = ln.Close()
		return err
	}
	return a.Run(ctx, ln)
}

func migrate(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	cfg, log, rest, err := setup("migrate", args, stderr, lookup)
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close(pool)

	switch {
	case len(rest) == 0 || (len(rest) == 1 && rest[0] == "up"):
		return db.Migrate(ctx, pool, log)
	case len(rest) == 2 && rest[0] == "down":
		target, err := strconv.Atoi(rest[1])
		if err != nil || target < 0 {
			return fmt.Errorf("migrate down needs a target version >= 0, got %q", rest[1])
		}
		return db.MigrateDown(ctx, pool, log, target)
	case len(rest) == 1 && rest[0] == "status":
		v, err := db.SchemaVersion(ctx, pool)
		if err != nil {
			return err
		}
		migs, err := db.Migrations()
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "schema version %d (this binary knows %d)\n", v, len(migs))
		return nil
	}
	return fmt.Errorf("usage: stashyard migrate [up | down <version> | status]")
}

// health checks a node's readiness endpoint. The container image has no shell or curl, so health checks use this.
func health(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "http://127.0.0.1:8080/readyz", "readiness URL to check")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %d", *url, resp.StatusCode)
	}
	return nil
}
