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
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/logging"
)

const usage = `Usage: stashyard <command> [flags]

Commands:
  serve                 Run a Stashyard node
  migrate [up]          Apply pending database migrations
  migrate down <ver>    Revert migrations down to version <ver>
  migrate status        Print the database schema version
  version               Print version information
  help                  Show this help

Every command reads its configuration from -config <file> (or STASHYARD_CONFIG) and STASHYARD_* variables.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}

// run is main without process globals, so it can be tested. It returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) int {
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
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to a YAML config file (env: STASHYARD_CONFIG)")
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
	defer pool.Close()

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
