// SPDX-License-Identifier: Apache-2.0

// Package app assembles a Stashyard node from its configuration.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/api"
	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/formats/all"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
	"github.com/infinitedepo/stashyard/internal/server"
	"github.com/infinitedepo/stashyard/internal/storage"
	"github.com/infinitedepo/stashyard/internal/storage/azure"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
	"github.com/infinitedepo/stashyard/internal/storage/s3"
)

// App is one running node.
type App struct {
	Config    config.Config
	Log       *slog.Logger
	Pool      *pgxpool.Pool
	Storage   storage.Driver
	Blobs     *blob.Store
	Artifacts *artifact.Store
	Repos     *repo.Store
	Bus       *notify.Bus
	Queue     *jobs.Queue
	Fetcher   *remote.Fetcher
	Server    *server.Server
}

// New connects to the database and storage, runs migrations if enabled, and wires every component.
func New(ctx context.Context, cfg config.Config, log *slog.Logger) (*App, error) {
	all.Register()

	box, err := secret.NewBox(cfg.Secrets.Key)
	if err != nil {
		return nil, err
	}
	pool, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			pool.Close()
		}
	}()
	if cfg.Database.AutoMigrate {
		if err := db.Migrate(ctx, pool, log); err != nil {
			return nil, fmt.Errorf("migrate: %w", err)
		}
	}
	driver, err := OpenStorage(ctx, cfg.Storage)
	if err != nil {
		return nil, err
	}

	a := &App{Config: cfg, Log: log, Pool: pool, Storage: driver}
	a.Blobs = blob.NewStore(pool, driver)
	a.Artifacts = artifact.NewStore(pool, a.Blobs, log)
	a.Bus = notify.NewBus(pool, log)
	a.Repos = repo.NewStore(pool, box, a.Bus, format.Known)
	a.Fetcher = remote.NewFetcher(pool, a.Blobs, remote.Options{
		Attempts: cfg.Remote.Attempts, Timeout: cfg.Remote.Timeout, StallTimeout: cfg.Remote.StallTimeout, Logger: log,
	})
	a.Queue = jobs.New(pool, jobs.Options{NodeID: cfg.Node.ID, Workers: cfg.Jobs.Workers, Logger: log})
	a.Queue.Register(api.GCJobKind, a.runGC)
	a.Queue.Register(pruneJobKind, func(ctx context.Context, _ jobs.Job) error {
		n, err := jobs.Prune(ctx, pool, 7*24*time.Hour)
		if n > 0 {
			log.Info("pruned finished jobs", "count", n)
		}
		return err
	})

	authz := auth.Bootstrap{Token: cfg.Auth.BootstrapToken}
	if cfg.Auth.BootstrapToken == "" {
		log.Warn("no bootstrap token configured: the node is read-only (set STASHYARD_BOOTSTRAP_TOKEN)")
	}
	if !box.Enabled() {
		log.Warn("no secrets key configured: remote repositories cannot store upstream credentials (set STASHYARD_SECRETS_KEY)")
	}

	a.Server = server.New(server.Options{
		Logger:            log,
		ShutdownTimeout:   cfg.Server.ShutdownTimeout,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		Checkers:          []server.Checker{db.Checker{Pool: pool}, storageChecker{driver}},
	})
	api.Register(a.Server.Mux(), api.Deps{
		Pool: pool, Repos: a.Repos, Artifacts: a.Artifacts, Auth: authz, Kick: a.Queue.Kick, NodeID: cfg.Node.ID, Log: log,
	})
	format.Mount(a.Server.Mux(), &format.Services{
		Repos: a.Repos, Artifacts: a.Artifacts, Blobs: a.Blobs, Fetcher: a.Fetcher, Auth: authz, Log: log,
	})
	ok = true
	return a, nil
}

const pruneJobKind = "jobs.prune"

// OpenStorage opens the configured storage driver.
func OpenStorage(ctx context.Context, c config.Storage) (storage.Driver, error) {
	switch c.Type {
	case "filesystem":
		return fs.New(c.Filesystem.Path)
	case "s3":
		return s3.New(ctx, c.S3)
	case "azure":
		return azure.New(ctx, c.Azure)
	}
	return nil, fmt.Errorf("unknown storage type %q", c.Type)
}

func (a *App) runGC(ctx context.Context, _ jobs.Job) error {
	gc := a.Config.GC
	st, err := a.Blobs.GC(ctx, blob.GCOptions{Grace: gc.Grace, UploadGrace: gc.UploadGrace}, a.Log)
	a.Log.Info("garbage collection finished", "blobs", st.Blobs, "orphans", st.Orphans, "uploads", st.Uploads,
		"bytesFreed", st.BytesFreed, "errors", st.Errors)
	if d, ok := a.Storage.(*fs.Driver); ok {
		cutoff := time.Now().Add(-gc.UploadGrace)
		_ = d.CleanTemp(func(fi os.FileInfo) bool { return fi.ModTime().Before(cutoff) })
	}
	if err == nil && st.Errors > 0 {
		err = errors.New(st.LastErrorMsg)
	}
	return err
}

// Run serves on ln and runs background work until ctx ends, then shuts down in order: stop taking requests and
// drain them, let running jobs finish or release them, then close the database pool.
func (a *App) Run(ctx context.Context, ln net.Listener) error {
	bgCtx, stopBG := context.WithCancel(context.WithoutCancel(ctx))
	var wg sync.WaitGroup
	wg.Go(func() { a.Bus.Run(bgCtx) })
	wg.Go(func() { a.Queue.Run(bgCtx) })
	wg.Go(func() { a.Queue.Schedule(bgCtx, "blob-gc", a.Config.GC.Interval, api.GCJobKind, struct{}{}) })
	wg.Go(func() { a.Queue.Schedule(bgCtx, "jobs-prune", 24*time.Hour, pruneJobKind, struct{}{}) })

	err := a.Server.Serve(ctx, ln)
	stopBG()
	wg.Wait()
	a.Pool.Close()
	return err
}

// Close releases resources of an App that was never Run.
func (a *App) Close() { a.Pool.Close() }

type storageChecker struct{ d storage.Driver }

func (storageChecker) Name() string                      { return "storage" }
func (s storageChecker) Check(ctx context.Context) error { return s.d.Ping(ctx) }
