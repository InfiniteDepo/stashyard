// SPDX-License-Identifier: Apache-2.0

// Package app assembles a Stashyard node from its configuration.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/api"
	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/artifactory"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/blobcache"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/declarative"
	"github.com/infinitedepo/stashyard/internal/export"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/formats/all"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/keyvault"
	"github.com/infinitedepo/stashyard/internal/ldapauth"
	"github.com/infinitedepo/stashyard/internal/mail"
	"github.com/infinitedepo/stashyard/internal/mcp"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/portal"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/release"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/replication"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/rewrap"
	"github.com/infinitedepo/stashyard/internal/scim"
	"github.com/infinitedepo/stashyard/internal/secret"
	"github.com/infinitedepo/stashyard/internal/server"
	"github.com/infinitedepo/stashyard/internal/servertiming"
	"github.com/infinitedepo/stashyard/internal/settings"
	"github.com/infinitedepo/stashyard/internal/sso"
	"github.com/infinitedepo/stashyard/internal/storage"
	"github.com/infinitedepo/stashyard/internal/storage/azure"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
	"github.com/infinitedepo/stashyard/internal/storage/s3"
	"github.com/infinitedepo/stashyard/internal/system"
	"github.com/infinitedepo/stashyard/internal/tracing"
	"github.com/infinitedepo/stashyard/internal/usage"
	"github.com/infinitedepo/stashyard/internal/vuln"
	"github.com/infinitedepo/stashyard/internal/webhook"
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
	IAM       *iam.Store
	Audit     *audit.Log
	Auth      *auth.Service
	// Settings holds the global vulnerability and API key policies, which admins can change at run time.
	Settings *settings.Store
	Vuln     *vuln.Gate
	Cleanup  *cleanup.Service
	// Exports copies uploads of generic local repositories to their export targets.
	Exports *export.Service
	// Webhooks delivers repository events to webhooks.
	Webhooks *webhook.Service
	// Replication writes, sequences and serves the replication feed of the repositories this site is the home of.
	Replication *replication.Service
	Server      *server.Server
	// Mail sends API key expiry reminders; nil without smtp.host.
	Mail *mail.Sender
	// directory is the LDAP directory; nil without auth.ldap.url.
	directory *ldapauth.Directory
	// sso signs users in through OIDC and SAML providers.
	sso *sso.SSO

	// Metrics reports the database pool and the cluster's job queue and storage use; nil with metrics off.
	Metrics *metrics.Collector
	// Secrets finds the stored secrets and the master keys they are sealed with.
	Secrets *rewrap.Store
	// secretsMetrics reports the secrets still sealed with previous master keys; nil with metrics off.
	secretsMetrics *rewrap.Collector

	trivy     *vuln.Trivy      // this node's scanner, whose databases it refreshes
	metricsLn net.Listener     // metrics.listen, when /metrics has its own port
	blobCache *blobcache.Cache // storage.cache, closed by Close
	metricsH  http.Handler     // what metricsLn serves
}

// minBootstrapTokenLen is the bootstrap token length below which the node warns at start.
const minBootstrapTokenLen = 32

// New connects to the database and storage, runs migrations if enabled, and wires every component.
func New(ctx context.Context, cfg config.Config, log *slog.Logger) (*App, error) {
	all.Register()

	box, err := secret.New(cfg.Secrets.Keys())
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	dbc := cfg.Database
	dbc.Log = log
	pool, err := db.Open(ctx, dbc)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			db.Close(pool)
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
	a.Blobs = blob.NewStore(pool, metrics.Storage(driver))
	if bc := cfg.Storage.Cache; bc.Path != "" {
		// The cache only speeds reads up: a node whose cache directory is unusable serves without it.
		if c, err := blobcache.Open(bc.Path, int64(bc.MaxSize), log); err != nil {
			log.Warn("blob disk cache disabled: its directory is not usable", "path", bc.Path, "err", err)
		} else {
			a.Blobs.SetCache(c)
			a.blobCache = c
			log.Info("blob disk cache enabled; its index is rebuilt from disk in the background", "path", bc.Path,
				"maxSize", bc.MaxSize.String())
		}
	}
	a.Artifacts = artifact.NewStore(pool, a.Blobs, log)
	// A node that lacks a master key stored secrets need refuses to start, naming the key, rather than failing to
	// decrypt them later.
	a.Secrets = rewrap.New(pool, box, a.Blobs, a.Artifacts, log)
	if box.Enabled() {
		log.Info("secrets master keys", "current", box.CurrentKeyID(), "previous", box.PreviousKeyIDs())
	}
	if err := a.Secrets.CheckDerivation(ctx, cfg.Secrets.AllowDerivationChange); err != nil {
		return nil, err
	}
	if err := a.Secrets.Check(ctx, cfg.Secrets.AllowMissingKeys); err != nil {
		return nil, err
	}
	a.Bus = notify.NewBus(pool, log)
	a.Repos = repo.NewStore(pool, box, a.Bus, format.Known)
	// Every node forgets the quota counters of a repository deleted on any node.
	a.Bus.Subscribe(repo.Topic, func(name string) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := a.Repos.Get(metrics.WithoutRequest(ctx), name); errors.Is(err, repo.ErrNotFound) {
				metrics.ForgetRepository(name)
			}
		}()
	})
	a.Exports = export.New(pool, a.Repos, a.Blobs, export.Options{
		NodeID: cfg.Node.ID, Workers: cfg.Exports.Workers, Lease: cfg.Exports.Lease, MaxAttempts: cfg.Exports.MaxAttempts,
		BackoffBase: cfg.Exports.Backoff, BackoffMax: cfg.Exports.MaxBackoff, Logger: log,
	})
	nets, err := cfg.Webhooks.Networks()
	if err != nil {
		return nil, err
	}
	repoNets, err := cfg.Webhooks.RepositoryNetworks()
	if err != nil {
		return nil, err
	}
	a.Webhooks = webhook.New(pool, box, webhook.Options{
		NodeID: cfg.Node.ID, Workers: cfg.Webhooks.Workers, Lease: cfg.Webhooks.Lease, Timeout: cfg.Webhooks.Timeout,
		MaxAttempts: cfg.Webhooks.MaxAttempts, BackoffBase: cfg.Webhooks.Backoff, BackoffMax: cfg.Webhooks.MaxBackoff,
		AllowedNetworks: nets, RepositoryAllowedNetworks: repoNets, AllowInsecureHTTP: cfg.Webhooks.AllowInsecureHTTP,
		Logger: log,
	})
	a.Audit = audit.New(pool, log)
	var replCert *tls.Certificate
	if rc := cfg.Replication; rc.ClientCertFile != "" {
		c, err := tls.LoadX509KeyPair(rc.ClientCertFile, rc.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("replication.clientCertFile: %w", err)
		}
		replCert = &c
	}
	rc := cfg.Replication
	a.Replication = replication.New(pool, a.Repos, a.Artifacts, a.Blobs, replication.Options{
		Retention: rc.FeedRetention, Audit: a.Audit, Logger: log,
		ClientIP:          func(r *http.Request) string { return a.Auth.ClientIP(r) },
		AllowInsecureHTTP: rc.AllowInsecureHTTP, PullInterval: rc.PullInterval, AutoResync: rc.AutoResync,
		ReconcileInterval: rc.ReconcileInterval, TrashRetention: rc.TrashRetention, MaxBackoff: rc.MaxBackoff,
		StallAfter: rc.StallAfter, Prefetch: rc.Prefetch, ClientCert: replCert, PeerTimeout: rc.PeerTimeout,
	})
	// Every artifact change queues its exports and its webhook deliveries, and goes to the replication feed, in the
	// transaction that commits it; so do the other changes replication carries.
	changeHooks := artifact.Hooks{a.Exports, a.Webhooks, a.Replication}
	a.Artifacts.SetHook(changeHooks)
	a.Artifacts.SetUpdateHook(a.Replication.ArtifactUpdated)
	a.Repos.OnChange(a.Replication.RepositoryChanged)
	a.Fetcher = remote.NewFetcher(pool, a.Blobs, remote.Options{
		Attempts: cfg.Remote.Attempts, Timeout: cfg.Remote.Timeout, StallTimeout: cfg.Remote.StallTimeout,
		StallMinBytes: cfg.Remote.StallMinBytes,
		RateLimitWait: cfg.Remote.RateLimitWait, Logger: log, Trace: cfg.Tracing,
	})
	a.Queue = jobs.New(pool, jobs.Options{NodeID: cfg.Node.ID, Workers: cfg.Jobs.Workers, Logger: log})
	a.Queue.Register(api.GCJobKind, a.runGC)
	a.Queue.Register(checksumsJobKind, a.runChecksums)
	a.IAM = iam.NewStore(pool, a.Bus)
	a.IAM.OnUserDisabled(a.Webhooks.UserDisabledTx)
	a.IAM.OnAudit(func(ctx context.Context, tx pgx.Tx, action, target string, details map[string]any) error {
		return a.Audit.RecordTx(ctx, tx, audit.Entry{Actor: "system", Action: action, Target: target, Success: true,
			Details: details})
	})
	a.Queue.Register(replication.PruneJobKind, func(ctx context.Context, _ jobs.Job) error {
		res, err := a.Replication.Prune(ctx)
		if res.Read+res.Expired > 0 {
			log.Info("pruned the replication feed", "read", res.Read, "expired", res.Expired)
		}
		if res.Expired > 0 {
			log.Warn("replication feed rows expired before every peer read them; those peers resync",
				"rows", res.Expired, "retention", a.Replication.Retention().String())
		}
		return err
	})
	a.Queue.Register(pruneJobKind, func(ctx context.Context, _ jobs.Job) error {
		n, err := jobs.Prune(ctx, pool, 7*24*time.Hour)
		if n > 0 {
			log.Info("pruned finished jobs", "count", n)
		}
		if err != nil {
			return err
		}
		n, err = a.IAM.Prune(ctx, 30*24*time.Hour)
		if n > 0 {
			log.Info("pruned expired sessions and keys", "count", n)
		}
		if err != nil {
			return err
		}
		n, err = a.Vuln.Store().PruneEvents(ctx, vulnEventRetention)
		if n > 0 {
			log.Info("pruned vulnerability events", "count", n)
		}
		if err != nil {
			return err
		}
		n, err = a.Cleanup.PruneRuns(ctx, cleanupRunRetention)
		if n > 0 {
			log.Info("pruned cleanup run history", "count", n)
		}
		if err != nil {
			return err
		}
		n, err = a.Webhooks.Prune(ctx, cfg.Webhooks.Retention)
		if n > 0 {
			log.Info("pruned webhook delivery log", "count", n)
		}
		return err
	})

	var directory auth.Directory
	if cfg.Auth.LDAP.Enabled() {
		if a.directory, err = ldapauth.New(cfg.Auth.LDAP); err != nil {
			return nil, err
		}
		directory = a.directory
	}
	if cfg.SMTP.Enabled() {
		if a.Mail, err = mail.New(cfg.SMTP); err != nil {
			return nil, err
		}
	}
	a.registerReminders()
	a.registerLDAPSync()
	a.Auth = auth.NewService(a.IAM, auth.Options{
		Directory:          directory,
		SSOInactivityLimit: cfg.Auth.Tokens.SSOInactivityLimit,
		KeyUse: auth.KeyUseOptions{Interval: cfg.Auth.KeyUse.WriteInterval, IdleAfter: time.Duration(cfg.Auth.KeyUse.IdleAfter),
			NewNetwork: cfg.Auth.KeyUse.NewNetwork, IPv4Prefix: cfg.Auth.KeyUse.IPv4Prefix, IPv6Prefix: cfg.Auth.KeyUse.IPv6Prefix},
		BootstrapToken:           cfg.Auth.BootstrapToken,
		TrustProxyHeaders:        cfg.Server.TrustProxyHeaders,
		FailedPasswordsPerMinute: float64(cfg.Auth.PasswordChecks.FailuresPerMinute),
		FailedPasswordBurst:      cfg.Auth.PasswordChecks.FailureBurst,
		PasswordChecks:           cfg.Auth.PasswordChecks.MaxConcurrent,
		PasswordCheckWait:        cfg.Auth.PasswordChecks.MaxWait,
		PasswordChecksPerAddress: cfg.Auth.PasswordChecks.MaxPerAddress,
		PasswordCacheTTL:         cfg.Auth.PasswordChecks.CacheTTL,
		PasswordCacheSize:        cfg.Auth.PasswordChecks.CacheSize,
		ClientIPv6PrefixBits:     cfg.Server.ClientIPv6PrefixBits,
		Audit:                    a.Audit,
		SessionTTL:               cfg.Auth.SessionTTL,
		SecureCookies:            httpx.IsHTTPS(cfg.Server.PublicURL),
		Logger:                   log,
	})
	if t := cfg.Auth.BootstrapToken; t != "" && len(t) < minBootstrapTokenLen {
		log.Warn("auth.bootstrapToken is shorter than 32 characters: use a long random value outside local development (hardening)")
	}
	if !box.Enabled() {
		log.Warn("no secrets key configured: remote repositories cannot store upstream credentials and single sign-on is unavailable (set STASHYARD_SECRETS_KEY)")
	}
	if err := a.bootstrapAdmin(ctx); err != nil {
		return nil, err
	}
	sign, err := sso.New(sso.Options{
		PublicURL:    cfg.Server.PublicURL,
		Key:          box.DeriveKey("sso-state"),
		Secrets:      box,
		Store:        a.IAM,
		StartSession: a.Auth.StartSession,
		Audit: func(r *http.Request, actor, action, target string, success bool, details map[string]any) {
			a.Audit.Record(r.Context(), audit.Entry{Actor: actor, Action: action, Target: target, IP: a.Auth.ClientIP(r),
				Success: success, Details: details})
		},
		Logger: log,
	}, cfg.Auth.OIDC, cfg.Auth.SAML, cfg.Auth.GitHub)
	if err != nil {
		return nil, err
	}
	a.Settings = settings.New(pool, a.Bus, log, cfg.Vulnerabilities.Policy, cfg.Auth.Tokens)
	if err := a.Settings.Load(ctx); err != nil {
		return nil, fmt.Errorf("load settings: %w", err)
	}
	if o := a.Settings.Overridden(); len(o) > 0 {
		log.Info("settings saved by an admin override the configuration; reset them in the portal or with "+
			"DELETE /api/v1/system/settings/<key> to use the configured values", "settings", o)
	}
	a.sso = sign
	a.registerSSOCheck()
	a.registerSCIMRevoke()
	scanner := imageScanner(cfg.Vulnerabilities.Trivy, log)
	a.trivy, _ = scanner.(*vuln.Trivy)
	a.Vuln = vuln.NewGate(vuln.NewStore(pool), a.Bus, vuln.Options{
		Policy:               cfg.Vulnerabilities.Policy,
		GlobalPolicy:         a.Settings.VulnPolicy,
		ExceptionMaxLifetime: time.Duration(cfg.Vulnerabilities.ExceptionMaxLifetime),
		PublicURL:            strings.TrimSuffix(cfg.Server.PublicURL, "/"),
		Actor: func(r *http.Request) (string, string) {
			name := "anonymous"
			if p, err := a.Auth.Principal(r); err == nil {
				name = p.Name()
			}
			return name, a.Auth.ClientIP(r)
		},
		Changed:        func() { a.enqueue(vuln.ReevaluateJobKind) },
		Scanner:        scanner,
		ScanTTL:        cfg.Vulnerabilities.Trivy.RescanAfter,
		ScanTimeout:    cfg.Vulnerabilities.Trivy.Timeout + 5*time.Minute,
		ArchiveScanner: archiveScanner(cfg.Vulnerabilities.Trivy, a.trivy, log),
		ArchiveLimits: vuln.ArchiveLimits{
			MaxSize:          cfg.Vulnerabilities.Trivy.Archives.MaxSize,
			MaxExtractedSize: cfg.Vulnerabilities.Trivy.Archives.MaxExtractedSize,
			MaxFiles:         cfg.Vulnerabilities.Trivy.Archives.MaxFiles,
		},
		ArchiveTempDir: cfg.Vulnerabilities.Trivy.Archives.TempDir,
		Blocked: func(ctx context.Context, tx pgx.Tx, b vuln.BlockedDownload) error {
			return a.Webhooks.DownloadBlockedTx(ctx, tx, b.Repository, webhook.BlockedData{Path: b.Path, Digest: b.Digest, PURL: b.PURL,
				Severity: b.Severity, Advisories: b.Advisories, Rules: b.Rules, Actor: b.Actor})
		},
		OpenBlob: func(ctx context.Context, digest string, size int64) (io.ReadCloser, error) {
			return a.Blobs.Open(ctx, digest, size, 0, -1)
		},
		Logger: log,
	})
	tdb := cfg.Vulnerabilities.TrivyDB
	a.Vuln.Store().SetTrivyDB(vuln.TrivyDBOptions{Enabled: tdb.Enabled, Repository: tdb.Repository,
		Username: tdb.Username, Password: tdb.Password, PlainHTTP: tdb.PlainHTTP, URL: tdb.URL,
		Distributions: tdb.Distributions, TempDir: tdb.TempDir})
	a.Queue.Register(vuln.RefreshJobKind, func(ctx context.Context, _ jobs.Job) error {
		changed, err := a.Vuln.Store().Refresh(ctx, vuln.FeedOptions{
			URL: cfg.Vulnerabilities.OSV.URL, Feeds: cfg.Vulnerabilities.OSV.Feeds,
		})
		// The Trivy DB after OSV: its import stages without the feeds' lock and takes it only to swap.
		trivyChanged, trivyErr := a.Vuln.Store().RefreshTrivy(ctx)
		changed, err = changed || trivyChanged, errors.Join(err, trivyErr)
		if changed {
			a.enqueue(vuln.ReevaluateJobKind)
		}
		if err != nil {
			// Feed errors are recorded per feed and retried at the next refresh; do not retry the whole job.
			log.Warn("vulnerability feed refresh", "err", err)
		}
		return nil
	})
	a.Queue.Register(vuln.ReevaluateJobKind, func(ctx context.Context, _ jobs.Job) error {
		n, newly, err := a.Vuln.Reevaluate(ctx)
		if n > 0 {
			log.Info("re-evaluated artifacts against vulnerability advisories", "count", n, "vulnerable", newly)
		}
		return err
	})
	applier := &declarative.Applier{IAM: a.IAM, Repos: a.Repos, Settings: a.Settings, Artifacts: a.Artifacts,
		Replication: declarativePeers{a.Replication},
		Audit: func(ctx context.Context, actor, action, target string, details map[string]any) {
			a.Audit.Record(ctx, audit.Entry{Actor: actor, Action: action, Target: target, Success: true, Details: details})
		}}

	buildStore := builds.NewStore(pool, a.Artifacts)
	a.Cleanup = cleanup.New(pool, a.Repos, cleanup.Options{Audit: a.Audit, Kick: a.Queue.Kick, Logger: log,
		Hook: changeHooks, Builds: buildStore, BuildRetention: a.Settings.BuildRetention})
	a.Queue.Register(cleanup.RunJobKind, a.Cleanup.RunJob)
	a.Queue.Register(cleanup.BuildRunJobKind, a.Cleanup.RunBuildsJob)
	a.Queue.Register(cleanup.DispatchJobKind, func(ctx context.Context, _ jobs.Job) error { return a.Cleanup.Dispatch(ctx) })
	a.Queue.Register(cleanup.PurgeJobKind, func(ctx context.Context, _ jobs.Job) error {
		_, err := a.Cleanup.PurgeExpired(ctx)
		return err
	})

	a.Server = server.New(server.Options{
		Logger:            log,
		ShutdownTimeout:   cfg.Server.ShutdownTimeout,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
		StallTimeout:      cfg.Server.StallTimeout,
		StallMinBytes:     cfg.Server.StallMinBytes,
		MaxConnections:    cfg.Server.MaxConnections,
		Checkers:          []server.Checker{db.Checker{Pool: pool}, storageChecker{driver}},
		Middleware:        a.middleware,
	})
	if cfg.Metrics.Enabled {
		a.Metrics = metrics.NewCollector(pool, log)
		a.secretsMetrics = a.Secrets.Collector()
		reg := metrics.NewRegistry(a.Metrics, a.secretsMetrics, a.Replication.PullCollector())
		if cfg.Metrics.Listen != "" {
			// Its own port, which is not exposed to clients: the token alone guards it.
			var lc net.ListenConfig
			if a.metricsLn, err = lc.Listen(ctx, "tcp", cfg.Metrics.Listen); err != nil {
				return nil, fmt.Errorf("metrics listen: %w", err)
			}
			defer func() {
				if !ok {
					_ = a.metricsLn.Close()
				}
			}()
			mux := http.NewServeMux()
			mux.Handle("GET /metrics", metrics.Handler(reg, cfg.Metrics.Token, nil, log))
			a.metricsH = mux
		} else {
			// The main port is public: repository names and traffic are for the token or an admin, unless
			// metrics.public says otherwise.
			var allow func(*http.Request) (bool, bool)
			if !cfg.Metrics.Public {
				allow = func(r *http.Request) (bool, bool) {
					p, err := a.Auth.Principal(r)
					if err != nil {
						return false, false
					}
					return p.IsAdmin(), !p.Anonymous()
				}
			}
			a.Server.Mux().Handle("GET /metrics", metrics.Handler(reg, cfg.Metrics.Token, allow, log))
		}
	}
	releases := release.NewStore(pool)
	releases.OnCreated(func(ctx context.Context, tx pgx.Tx, virtID int64, rel *release.Release) error {
		d := webhook.ReleaseData{Name: rel.Name, Description: rel.Description, CreatedBy: rel.CreatedBy,
			ArtifactCount: len(rel.Artifacts), Artifacts: rel.Artifacts}
		if len(rel.Artifacts) > webhook.MaxReleaseArtifacts {
			d.Artifacts, d.ArtifactsTruncated = rel.Artifacts[:webhook.MaxReleaseArtifacts], true
		}
		return a.Webhooks.ReleaseCreatedTx(ctx, tx, virtID, d)
	})
	api.Register(a.Server.Mux(), api.Deps{
		Pool: pool, Repos: a.Repos, Artifacts: a.Artifacts, Auth: a.Auth, IAM: a.IAM, Audit: a.Audit, SSO: sign,
		CI: sso.NewCIExchange(a.IAM, nil), Vuln: a.Vuln, Cleanup: a.Cleanup, Exports: a.Exports,
		Webhooks: a.Webhooks, Replication: a.Replication, Releases: releases, Builds: buildStore, Tokens: a.Settings.TokenPolicy,
		Settings: a.Settings, Kick: a.Queue.Kick,
		NodeID: cfg.Node.ID, Log: log,
		Apply: func(ctx context.Context, doc []byte, actor string) (any, error) {
			d, err := declarative.Parse(doc)
			if err != nil {
				return nil, err
			}
			return applier.Apply(ctx, d, actor)
		},
	})
	scimTokens := make([]scim.ConfigToken, len(cfg.Auth.SCIM.Tokens))
	for i, t := range cfg.Auth.SCIM.Tokens {
		scimTokens[i] = scim.ConfigToken{Provider: t.Provider, Token: t.Token}
	}
	scim.New(scim.Options{Store: a.IAM, Providers: sign, Tokens: scimTokens, PublicURL: cfg.Server.PublicURL,
		Audit: a.Audit, ClientIP: a.Auth.ClientIP, Logger: log}).Register(a.Server.Mux())
	a.Replication.Register(a.Server.Mux())
	portal.Register(a.Server.Mux())
	services := &format.Services{
		Repos: a.Repos, Artifacts: a.Artifacts, Blobs: a.Blobs, Fetcher: a.Fetcher, Auth: a.Auth, Audit: a.Auth,
		Gate: a.Vuln, Log: log, PublicURL: cfg.Server.PublicURL, TrustProxyHeaders: cfg.Server.TrustProxyHeaders,
		Pool: a.Pool, MaxLFSObjectSize: cfg.Remote.MaxLFSObjectSize,
		MaxPodUnpacked: cfg.Formats.CocoaPods.MaxUnpackedSize,
	}
	a.Bus.Subscribe(repo.Topic, func(string) { services.ForgetRepositories() })
	handlers := format.Mount(a.Server.Mux(), services)
	if cfg.Artifactory.Enabled {
		// Off, nothing under /artifactory is routed (ADR 0020): the generic 404, and none of its code runs.
		art := artifactory.New(artifactory.Options{Repos: a.Repos, Auth: a.Auth, PublicURL: cfg.Server.PublicURL,
			Version: cfg.Artifactory.Version, Aliases: cfg.Artifactory.Aliases, Log: log, Services: services,
			Handlers: handlers, FolderDeleteMax: cfg.Artifactory.FolderDelete.MaxFiles,
			ListingMax: cfg.Artifactory.Listing.MaxEntries, ListingTimeout: cfg.Artifactory.Listing.Timeout, AQLMaxQuery: cfg.Artifactory.AQL.MaxQueryLength,
			AQLMaxResults: cfg.Artifactory.AQL.MaxResults, AQLTimeout: cfg.Artifactory.AQL.Timeout,
			RatePerSecond: cfg.Artifactory.Rate.PerSecond, RateBurst: cfg.Artifactory.Rate.Burst,
			SearchRatePerSecond: cfg.Artifactory.Search.Rate.PerSecond, SearchRateBurst: cfg.Artifactory.Search.Rate.Burst,
			Builds: a.Server.Mux(), Tokens: a.Server.Mux()})
		art.Register(a.Server.Mux())
		a.Repos.SetNameCheck(art.CheckName)
	}
	if cfg.MCP.Enabled {
		// Off, /mcp is not routed (ADR 0021): the generic 404, and none of its code runs.
		a.Server.Mux().Handle("POST /mcp", mcp.New(mcp.Options{Repos: a.Repos, Artifacts: a.Artifacts, Access: a.Auth,
			Gate: a.Vuln, PublicURL: cfg.Server.PublicURL, RatePerSecond: cfg.MCP.Rate.PerSecond, RateBurst: cfg.MCP.Rate.Burst,
			ServiceKeysOnly: cfg.MCP.APIKeys == config.MCPKeysService, Log: log,
			Checksums: func(ctx context.Context, digest string) (string, string, error) {
				sums, err := a.Artifacts.Blobs().Checksums(ctx, digest)
				return sums.SHA1, sums.MD5, err
			}}))
	}
	if cfg.Apply.File != "" {
		if err := a.applyFile(ctx, applier, cfg.Apply.File); err != nil {
			return nil, err
		}
	}
	if cfg.Artifactory.Enabled {
		// After the config-as-code file, which may create the repositories the aliases name.
		if err := artifactory.CheckRepositories(ctx, a.Repos, cfg.Artifactory.Aliases, log); err != nil {
			return nil, fmt.Errorf("artifactory.enabled: %w", err)
		}
	}
	ok = true
	return a, nil
}

// middleware wraps every request: its Server-Timing header (when server.serverTiming is on), a trace span (when
// tracing is on), metrics, the security headers, the caller's
// identity, the soft quota warning header, then the API's body limit.
func (a *App) middleware(h http.Handler) http.Handler {
	h = metrics.Middleware(securityHeaders(a.limitInbound(a.Auth.Middleware(quota.Middleware(limitAPIBodies(h)))),
		a.Config.Server.PublicURL))
	if a.Config.Tracing {
		h = tracing.Handler(h)
	}
	if a.Config.Server.ServerTiming {
		h = servertiming.Middleware(h)
	}
	return h
}

const pruneJobKind = "jobs.prune"

// usageFoldInterval is how often each node tries to fold repository usage deltas (internal/usage).
const usageFoldInterval = 10 * time.Second

// replicationPruneInterval is how often replication feed retention runs.
const replicationPruneInterval = 5 * time.Minute

// vulnEventRetention is how long blocked and reported download events are kept.
const vulnEventRetention = 90 * 24 * time.Hour

// cleanupRunRetention is how long cleanup run history is kept (deletes themselves stay in the audit log).
const cleanupRunRetention = 90 * 24 * time.Hour

// enqueue queues a job of kind unless one is already queued or running, and wakes a worker.
func (a *App) enqueue(kind string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, ok, err := jobs.Enqueue(ctx, a.Pool, kind, struct{}{}, jobs.EnqueueOptions{UniqueKey: kind}); err != nil {
		a.Log.Warn("enqueue job", "kind", kind, "err", err)
	} else if ok {
		a.Queue.Kick()
	}
}

// bootstrapAdmin creates the configured initial admin if no enabled admin exists, once across the cluster.
func (a *App) bootstrapAdmin(ctx context.Context) error {
	ia := a.Config.Auth.InitialAdmin
	return db.WithLock(ctx, a.Pool, db.LockKey("bootstrap-admin"), func(ctx context.Context, _ *pgxpool.Conn) error {
		n, err := a.IAM.CountAdmins(ctx)
		if err != nil || n > 0 {
			return err
		}
		if ia.Password == "" {
			if a.Config.Auth.BootstrapToken == "" {
				a.Log.Warn("no admin user exists: set STASHYARD_ADMIN_PASSWORD to create one, or STASHYARD_BOOTSTRAP_TOKEN for break-glass access")
			}
			return nil
		}
		u, err := a.IAM.GetUser(ctx, ia.Username)
		switch {
		case errors.Is(err, iam.ErrNotFound):
			_, err = a.IAM.CreateUser(ctx, iam.NewUser{Username: ia.Username, Password: ia.Password, Admin: true})
			if errors.Is(err, iam.ErrExists) {
				// Created meanwhile by another node, whose lock session ended in a failover while it worked: this
				// work is not fenced, and needs not be.
				return nil
			}
		case err == nil:
			// The account exists but is not an enabled admin: restore it, with the configured password.
			t := true
			f := false
			if _, err = a.IAM.UpdateUser(ctx, u.Username, iam.UserPatch{Admin: &t, Disabled: &f}); err == nil && u.Source == iam.SourceLocal {
				// Restoring the configured admin keeps its keys: this runs at startup, not on a suspected leak.
				_, err = a.IAM.SetPassword(ctx, u.Username, ia.Password, false)
			}
		}
		if err != nil {
			return fmt.Errorf("create initial admin %s: %w", ia.Username, err)
		}
		a.Log.Info("created initial admin user", "user", ia.Username)
		a.Audit.Record(ctx, audit.Entry{Actor: "system", Action: "user.create", Target: ia.Username,
			Success: true, Details: map[string]any{"admin": true, "initial": true}})
		return nil
	})
}

// applyFile applies the configuration-as-code file at startup, once at a time across the cluster.
// declarativePeers applies the replication peers of a configuration document.
type declarativePeers struct{ s *replication.Service }

func (d declarativePeers) PutPeer(ctx context.Context, p declarative.ReplicationPeer, by string) (bool, string, error) {
	before, _ := d.s.Peer(ctx, p.Name)
	after, created, err := d.s.PutPeer(ctx, replication.PeerInput{Name: p.Name, Description: p.Description, URL: p.URL,
		Key: p.Key, CACert: p.CACert, CertSHA256: p.CertSHA256, LinkKey: p.LinkKey}, by, false)
	if err != nil {
		return false, "", err
	}
	switch {
	case (before == nil || !before.HasLinkKey) && after.HasLinkKey:
		return created, "create", nil
	case before != nil && !before.LinkKeyRotating && after.LinkKeyRotating:
		return created, "rotate", nil
	}
	return created, "", nil
}

func (a *App) applyFile(ctx context.Context, ap *declarative.Applier, path string) error {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the operator chooses the file.
	if err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	d, err := declarative.Parse(data)
	if err != nil {
		return fmt.Errorf("apply %s: %w", path, err)
	}
	// The server's own file may name secrets in files and Key Vault (replicationPeers); documents sent to the API
	// may not.
	fileAp := *ap
	fileAp.Secret = func(ctx context.Context, file, ref string) (string, error) {
		if file != "" {
			b, err := os.ReadFile(file) //nolint:gosec // G304: the operator chooses the file.
			return strings.TrimSpace(string(b)), err
		}
		return keyvault.New(nil, nil, a.Config.Secrets.KeyVaultHostSuffix).Resolve(ctx, ref)
	}
	return db.WithLock(ctx, a.Pool, db.LockKey("apply"), func(ctx context.Context, _ *pgxpool.Conn) error {
		res, err := fileAp.Apply(ctx, d, "system")
		if err != nil {
			return fmt.Errorf("apply %s: %w", path, err)
		}
		a.Log.Info("applied configuration file", "file", path, "created", len(res.Created), "updated", len(res.Updated))
		a.Audit.Record(ctx, audit.Entry{Actor: "system", Action: "system.apply", Target: path, Success: true,
			Details: map[string]any{"result": res}})
		return nil
	})
}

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
	a.Log.Info("garbage collection finished", "blobs", st.Blobs, "orphans", st.Orphans, "uploads", st.Uploads, "sessions", st.Sessions,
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
	wg.Go(func() { a.Exports.Run(bgCtx) })
	wg.Go(func() { a.Webhooks.Run(bgCtx) })
	if a.trivy != nil {
		wg.Go(func() { a.refreshTrivy(bgCtx) })
	}
	wg.Go(func() { system.Heartbeat(bgCtx, a.Pool, a.Config.Node.ID, a.Log) })
	wg.Go(func() { usage.Run(bgCtx, a.Pool, usageFoldInterval, a.Log) })
	wg.Go(func() { a.Replication.RunSequencer(bgCtx) })
	wg.Go(func() { a.Replication.RunPuller(bgCtx) })
	wg.Go(func() {
		a.Queue.Schedule(bgCtx, "replication-prune", replicationPruneInterval, replication.PruneJobKind, struct{}{})
	})
	wg.Go(func() { a.Queue.Schedule(bgCtx, "blob-gc", a.Config.GC.Interval, api.GCJobKind, struct{}{}) })
	if a.Config.Blob.Checksums.Enabled {
		wg.Go(func() {
			a.Queue.Schedule(bgCtx, "blob-checksums", a.Config.Blob.Checksums.Interval, checksumsJobKind, struct{}{})
		})
	}
	wg.Go(func() { a.Queue.Schedule(bgCtx, "jobs-prune", 24*time.Hour, pruneJobKind, struct{}{}) })
	if a.directory != nil {
		wg.Go(func() { a.Queue.Schedule(bgCtx, "ldap-sync", time.Hour, ldapSyncJobKind, struct{}{}) })
	}
	wg.Go(func() { a.Queue.Schedule(bgCtx, "scim-revoke-disabled-keys", time.Hour, scimRevokeJobKind, struct{}{}) })
	if a.sso.RefreshCheckEnabled() {
		wg.Go(func() { a.Queue.Schedule(bgCtx, "sso-refresh-check", time.Hour, ssoCheckJobKind, struct{}{}) })
	}
	if a.Mail != nil {
		wg.Go(func() { a.Queue.Schedule(bgCtx, "token-reminders", remindersInterval, remindersJobKind, struct{}{}) })
	}
	// Always: with no OSV URL and the Trivy DB off, the refresh still removes an earlier Trivy DB import (a cheap
	// check when there is none).
	wg.Go(func() {
		a.Queue.Schedule(bgCtx, "vuln-refresh", a.Config.Vulnerabilities.OSV.RefreshInterval, vuln.RefreshJobKind, struct{}{})
	})
	wg.Go(func() { a.Queue.Schedule(bgCtx, "vuln-reevaluate", 15*time.Minute, vuln.ReevaluateJobKind, struct{}{}) })
	if a.Config.Cleanup.Enabled {
		wg.Go(func() { a.Queue.Schedule(bgCtx, "cleanup-dispatch", time.Minute, cleanup.DispatchJobKind, struct{}{}) })
	}
	wg.Go(func() { a.Queue.Schedule(bgCtx, "cleanup-purge", time.Hour, cleanup.PurgeJobKind, struct{}{}) })

	if a.Metrics != nil {
		wg.Go(func() { a.Metrics.Run(bgCtx) })
		wg.Go(func() { a.secretsMetrics.Run(bgCtx) })
	}
	var metricsSrv *http.Server
	if a.metricsLn != nil {
		metricsSrv = &http.Server{Handler: a.metricsH, ReadHeaderTimeout: a.Config.Server.ReadHeaderTimeout,
			ErrorLog: slog.NewLogLogger(a.Log.Handler(), slog.LevelWarn)}
		wg.Go(func() {
			if err := metricsSrv.Serve(a.metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.Log.Error("metrics server", "err", err)
			}
		})
		a.Log.Info("serving metrics", "addr", a.metricsLn.Addr().String())
	}

	err := a.Server.Serve(ctx, ln)
	if metricsSrv != nil {
		_ = metricsSrv.Close()
	}
	stopBG()
	wg.Wait()
	flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := a.Artifacts.FlushDownloads(flushCtx); err != nil {
		a.Log.Warn("flush download counts", "err", err)
	}
	cancel()
	if a.blobCache != nil {
		// After serving ends: stops its background work and releases its lock file, for the next process.
		_ = a.blobCache.Close()
	}
	db.Close(a.Pool)
	return err
}

// Close releases resources of an App that was never Run.
func (a *App) Close() {
	if a.metricsLn != nil {
		_ = a.metricsLn.Close()
	}
	if a.blobCache != nil {
		_ = a.blobCache.Close() // releases its lock file
	}
	db.Close(a.Pool)
}

// MetricsAddr is the address /metrics is served on when it has its own port (metrics.listen), else "".
func (a *App) MetricsAddr() string {
	if a.metricsLn == nil {
		return ""
	}
	return a.metricsLn.Addr().String()
}

type storageChecker struct{ d storage.Driver }

func (storageChecker) Name() string                      { return "storage" }
func (s storageChecker) Check(ctx context.Context) error { return s.d.Ping(ctx) }

// refreshTrivy keeps this node's Trivy databases current: at start, then whenever they are due.
func (a *App) refreshTrivy(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if err := a.trivy.RefreshDB(ctx); err != nil && ctx.Err() == nil {
			a.Log.Warn("could not download Trivy's databases; retrying", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// archiveScanner returns the scanner for package archives: this node's Trivy, when archive scans are on.
func archiveScanner(t config.Trivy, trivy *vuln.Trivy, log *slog.Logger) vuln.ArchiveScanner {
	if !t.Archives.Enabled {
		return nil
	}
	if trivy == nil {
		log.Warn("package archives are not content-scanned: vulnerabilities.trivy.archives.enabled needs Trivy " +
			"(vulnerabilities.trivy.path)")
		return nil
	}
	return trivy
}

// imageScanner returns the configured container image scanner, or nil (with a warning) when there is none.
func imageScanner(t config.Trivy, log *slog.Logger) vuln.ImageScanner {
	if t.Path == "" {
		log.Warn("container images are not content-scanned: set vulnerabilities.trivy.path to enable Trivy scans")
		return nil
	}
	return &vuln.Trivy{Path: t.Path, Server: t.Server, CacheDir: t.CacheDir, Offline: t.Offline, Timeout: t.Timeout}
}
