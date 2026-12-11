// SPDX-License-Identifier: Apache-2.0

// Command stashyard is the Stashyard server and CLI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/logging"
	"github.com/infinitedepo/stashyard/internal/server"
)

const usage = `Usage: stashyard <command> [flags]

Commands:
  serve     Run a Stashyard node
  version   Print version information
  help      Show this help

Run "stashyard <command> -h" for a command's flags.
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
	switch args[0] {
	case "serve":
		if err := serve(ctx, args[1:], stderr, lookup); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			_, _ = fmt.Fprintf(stderr, "stashyard serve: %v\n", err)
			return 1
		}
		return 0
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
}

func serve(ctx context.Context, args []string, stderr io.Writer, lookup config.LookupEnv) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to a YAML config file (env: STASHYARD_CONFIG)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if *configPath == "" {
		*configPath, _ = lookup(config.EnvPrefix + "CONFIG")
	}

	cfg, err := config.Load(*configPath, lookup)
	if err != nil {
		return err
	}
	log, err := logging.New(stderr, cfg.Log.Level, cfg.Log.Format)
	if err != nil {
		return err
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	srv := server.New(server.Options{
		Logger:            log,
		ShutdownTimeout:   cfg.Server.ShutdownTimeout,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
	})
	return srv.Serve(ctx, ln)
}
