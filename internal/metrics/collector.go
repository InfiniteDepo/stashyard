// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/system"
)

// RefreshInterval is how often the cluster-wide gauges are read from the database. Reading them scans the
// artifact and job tables, so it happens in the background (with jitter, so nodes do not all scan at once), never
// in a scrape.
const RefreshInterval = 5 * time.Minute

func desc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc(namespace+"_"+name, help, labels, nil)
}

var (
	descInfo             = desc("build_info", "Always 1; the labels carry the version and commit of this node.", "version", "commit")
	descPoolConns        = desc("db_pool_connections", "Database pool connections by state.", "state")
	descPoolMax          = desc("db_pool_max_connections", "Database pool size limit.")
	descPoolAcquires     = desc("db_pool_acquires_total", "Connections acquired from the database pool.")
	descPoolEmpty        = desc("db_pool_empty_acquires_total", "Acquires that had to wait for a connection because none was idle.")
	descPoolCanceled     = desc("db_pool_canceled_acquires_total", "Acquires canceled while waiting for a connection.")
	descPoolWait         = desc("db_pool_acquire_seconds_total", "Total time spent acquiring database connections.")
	descJobs             = desc("jobs", "Jobs in the cluster-wide queue by kind and state (queued, running, failed).", "kind", "state")
	descJobsOldest       = desc("jobs_oldest_queued_seconds", "Age of the oldest job that is due and waiting for a worker (0 when none).")
	descStoredBytes      = desc("storage_stored_bytes", "Bytes in the object store, counting each distinct blob once.")
	descBlobs            = desc("storage_blobs", "Distinct blobs in the object store.")
	descRepoArtifacts    = desc("repository_artifacts", "Artifacts per repository.", "repository", "format", "kind")
	descRepoBytes        = desc("repository_bytes", "Logical bytes per repository (shared content counted in each).", "repository", "format", "kind")
	descRepoTrash        = desc("repository_trash_bytes", "Bytes in each repository's trash.", "repository", "format", "kind")
	descQuotaBytes       = desc("repository_quota_bytes", "Storage quota of each repository that has one, in logical bytes, by limit (soft, hard).", "repository", "limit")
	descQuotaFiles       = desc("repository_quota_artifacts", "Artifact-count quota of each repository that has one, by limit (soft, hard).", "repository", "limit")
	descExportQueue      = desc("export_queue_depth", "Exports in the cluster-wide outbox by state (pending: waiting, running or to be retried; failed: out of attempts).", "state")
	descExportLag        = desc("export_lag_seconds", "Age of the oldest export that is pending (0 when none).")
	descWebhookQueue     = desc("webhook_queue_depth", "Webhook deliveries in the cluster-wide outbox by state (pending: waiting, running or to be retried; failed: out of attempts, until pruned).", "state")
	descWebhookLag       = desc("webhook_lag_seconds", "Age of the oldest webhook delivery that is pending (0 when none).")
	descReplRetained     = desc("replication_feed_retained_rows", "Rows kept in the replication feed, by state (sequenced: estimated from the table statistics; pending: waiting for the sequencer, counted).", "state")
	descReplOldest       = desc("replication_feed_oldest_seconds", "Age of the oldest row kept in the replication feed (0 when none): near replication.feedRetention, a peer is about to miss changes.")
	descReplPending      = desc("replication_feed_unsequenced_seconds", "Age of the oldest replication feed row the sequencer has not numbered yet (0 when none).")
	descChecksumsPending = desc("blob_checksums_pending", "Estimated blobs still without a SHA-1 and MD5: those the blob.checksums job could not read and that still have none, plus, until its pass is done, an estimate at its last run of those after its cursor (counted in the next 10000 blobs, extrapolated past them from the table statistics).")
	descRefreshed        = desc("cluster_stats_refreshed_timestamp_seconds", "When this node last read the job queue and storage gauges from the database.")
)

// Collector reports a node's database pool and the cluster's job queue and storage usage.
type Collector struct {
	pool *pgxpool.Pool
	log  *slog.Logger

	mu      sync.Mutex
	at      time.Time           // when cluster was read; zero before the first refresh
	cluster []prometheus.Metric // the job queue and storage gauges
	oldest  *time.Time          // run_at of the oldest due queued job, if any
	export  *time.Time          // created_at of the oldest pending export, if any
	webhook *time.Time          // created_at of the oldest pending webhook delivery, if any
	feed    *time.Time          // created_at of the oldest replication feed row, if any
	pending *time.Time          // created_at of the oldest replication feed row without a seq, if any
}

// NewCollector returns a Collector reading pool.
func NewCollector(pool *pgxpool.Pool, log *slog.Logger) *Collector {
	return &Collector{pool: pool, log: log}
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descInfo, descPoolConns, descPoolMax, descPoolAcquires, descPoolEmpty,
		descPoolCanceled, descPoolWait, descJobs, descJobsOldest, descStoredBytes, descBlobs, descRepoArtifacts,
		descRepoBytes, descRepoTrash, descQuotaBytes, descQuotaFiles, descExportQueue, descExportLag, descWebhookQueue, descWebhookLag, descReplRetained, descReplOldest,
		descReplPending, descChecksumsPending, descRefreshed} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(descInfo, prometheus.GaugeValue, 1, buildinfo.Version, buildinfo.Commit)
	s := c.pool.Stat()
	ch <- prometheus.MustNewConstMetric(descPoolConns, prometheus.GaugeValue, float64(s.AcquiredConns()), "acquired")
	ch <- prometheus.MustNewConstMetric(descPoolConns, prometheus.GaugeValue, float64(s.IdleConns()), "idle")
	ch <- prometheus.MustNewConstMetric(descPoolConns, prometheus.GaugeValue, float64(s.ConstructingConns()), "constructing")
	ch <- prometheus.MustNewConstMetric(descPoolMax, prometheus.GaugeValue, float64(s.MaxConns()))
	ch <- prometheus.MustNewConstMetric(descPoolAcquires, prometheus.CounterValue, float64(s.AcquireCount()))
	ch <- prometheus.MustNewConstMetric(descPoolEmpty, prometheus.CounterValue, float64(s.EmptyAcquireCount()))
	ch <- prometheus.MustNewConstMetric(descPoolCanceled, prometheus.CounterValue, float64(s.CanceledAcquireCount()))
	ch <- prometheus.MustNewConstMetric(descPoolWait, prometheus.CounterValue, s.AcquireDuration().Seconds())
	c.mu.Lock()
	cluster, at, oldest, export, webhook, feed, pending := c.cluster, c.at, c.oldest, c.export, c.webhook, c.feed, c.pending
	c.mu.Unlock()
	if at.IsZero() {
		return
	}
	for _, m := range cluster {
		ch <- m
	}
	age := 0.0
	if oldest != nil {
		age = max(time.Since(*oldest).Seconds(), 0)
	}
	ch <- prometheus.MustNewConstMetric(descJobsOldest, prometheus.GaugeValue, age)
	lag := 0.0
	if export != nil {
		lag = max(time.Since(*export).Seconds(), 0)
	}
	ch <- prometheus.MustNewConstMetric(descExportLag, prometheus.GaugeValue, lag)
	whLag := 0.0
	if webhook != nil {
		whLag = max(time.Since(*webhook).Seconds(), 0)
	}
	ch <- prometheus.MustNewConstMetric(descWebhookLag, prometheus.GaugeValue, whLag)
	ch <- prometheus.MustNewConstMetric(descReplOldest, prometheus.GaugeValue, age0(feed))
	ch <- prometheus.MustNewConstMetric(descReplPending, prometheus.GaugeValue, age0(pending))
	ch <- prometheus.MustNewConstMetric(descRefreshed, prometheus.GaugeValue, float64(at.UnixNano())/1e9)
}

// Run refreshes the cluster-wide gauges now and then about every RefreshInterval until ctx ends.
func (c *Collector) Run(ctx context.Context) {
	for {
		c.Refresh(ctx)
		// Jitter of up to a fifth of the interval spreads the nodes' scans.
		wait := RefreshInterval + time.Duration(rand.Int64N(int64(RefreshInterval/5))) //nolint:gosec // G404: jitter, not security
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Refresh reads the job queue and storage gauges from the database. On an error the previous values are kept.
func (c *Collector) Refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	jobs, oldest, err := c.jobs(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("metrics: read job queue", "err", err)
		}
		return
	}
	exports, export, err := c.exports(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("metrics: read export outbox", "err", err)
		}
		return
	}
	jobs = append(jobs, exports...)
	hooks, webhook, err := c.webhooks(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("metrics: read webhook outbox", "err", err)
		}
		return
	}
	jobs = append(jobs, hooks...)
	repl, feed, pending, err := c.replication(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("metrics: read replication feed", "err", err)
		}
		return
	}
	jobs = append(jobs, repl...)
	sums, err := c.checksums(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("metrics: read blob checksum backfill state", "err", err)
		}
		return
	}
	jobs = append(jobs, sums...)
	u, err := system.StorageUsage(ctx, c.pool)
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("metrics: read storage usage", "err", err)
		}
		return
	}
	out := jobs
	out = append(out,
		prometheus.MustNewConstMetric(descStoredBytes, prometheus.GaugeValue, float64(u.StoredBytes)),
		prometheus.MustNewConstMetric(descBlobs, prometheus.GaugeValue, float64(u.Blobs)))
	for _, r := range u.Repositories {
		out = append(out,
			prometheus.MustNewConstMetric(descRepoArtifacts, prometheus.GaugeValue, float64(r.Artifacts), r.Repository, r.Format, r.Kind),
			prometheus.MustNewConstMetric(descRepoBytes, prometheus.GaugeValue, float64(r.Bytes), r.Repository, r.Format, r.Kind),
			prometheus.MustNewConstMetric(descRepoTrash, prometheus.GaugeValue, float64(r.TrashBytes), r.Repository, r.Format, r.Kind))
		if q := r.Quota; q != nil {
			for _, l := range []struct {
				d     *prometheus.Desc
				v     int64
				limit string
			}{{descQuotaBytes, q.SoftBytes, "soft"}, {descQuotaBytes, q.HardBytes, "hard"},
				{descQuotaFiles, q.SoftArtifacts, "soft"}, {descQuotaFiles, q.HardArtifacts, "hard"}} {
				if l.v > 0 {
					out = append(out, prometheus.MustNewConstMetric(l.d, prometheus.GaugeValue, float64(l.v), r.Repository, l.limit))
				}
			}
		}
	}
	c.mu.Lock()
	c.cluster, c.oldest, c.export, c.webhook, c.feed, c.pending, c.at = out, oldest, export, webhook, feed, pending, time.Now()
	c.mu.Unlock()
}

// checksums reports the pending estimate the last blob.checksums run saved; nothing before the first run.
func (c *Collector) checksums(ctx context.Context) ([]prometheus.Metric, error) {
	// Once a pass has finished (done_at), what is pending is the failed blobs that still have no checksums, counted
	// now: one uploaded again since has them, and the gauge drops without waiting for the next pass. Before that,
	// the estimate of the last run (blob.Store.estimatePending; the same failure count, the same query).
	var pending *int64
	if err := c.pool.QueryRow(ctx, `SELECT CASE WHEN done_at IS NOT NULL THEN
			(SELECT count(*) FROM blob_checksum_failures f JOIN blobs b ON b.digest = f.digest
				WHERE b.sha1 IS NULL OR b.md5 IS NULL)
		ELSE pending_estimate END FROM blob_checksum_state`).Scan(&pending); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if pending == nil {
		return nil, nil
	}
	return []prometheus.Metric{prometheus.MustNewConstMetric(descChecksumsPending, prometheus.GaugeValue, float64(*pending))}, nil
}

func (c *Collector) jobs(ctx context.Context) ([]prometheus.Metric, *time.Time, error) {
	rows, err := c.pool.Query(ctx, `SELECT kind, state, count(*) FROM jobs
		WHERE state IN ('queued', 'running', 'failed') GROUP BY kind, state`)
	if err != nil {
		return nil, nil, err
	}
	counts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[system.JobCount])
	if err != nil {
		return nil, nil, err
	}
	var out []prometheus.Metric
	for _, jc := range counts {
		out = append(out, prometheus.MustNewConstMetric(descJobs, prometheus.GaugeValue, float64(jc.Count), jc.Kind, jc.State))
	}
	var oldest *time.Time
	if err := c.pool.QueryRow(ctx, `SELECT min(run_at) FROM jobs WHERE state = 'queued' AND run_at <= now()`).
		Scan(&oldest); err != nil {
		return nil, nil, err
	}
	return out, oldest, nil
}

func (c *Collector) exports(ctx context.Context) ([]prometheus.Metric, *time.Time, error) {
	var (
		pending, failed int64
		oldest          *time.Time
	)
	if err := c.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state <> 'failed'), count(*) FILTER (WHERE state = 'failed'),
		min(created_at) FILTER (WHERE state <> 'failed') FROM export_outbox`).Scan(&pending, &failed, &oldest); err != nil {
		return nil, nil, err
	}
	return []prometheus.Metric{
		prometheus.MustNewConstMetric(descExportQueue, prometheus.GaugeValue, float64(pending), "pending"),
		prometheus.MustNewConstMetric(descExportQueue, prometheus.GaugeValue, float64(failed), "failed"),
	}, oldest, nil
}

func (c *Collector) webhooks(ctx context.Context) ([]prometheus.Metric, *time.Time, error) {
	var (
		pending, failed int64
		oldest          *time.Time
	)
	if err := c.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state IN ('pending', 'running')),
		count(*) FILTER (WHERE state = 'failed'), min(created_at) FILTER (WHERE state IN ('pending', 'running'))
		FROM webhook_deliveries WHERE state <> 'succeeded'`).Scan(&pending, &failed, &oldest); err != nil {
		return nil, nil, err
	}
	return []prometheus.Metric{
		prometheus.MustNewConstMetric(descWebhookQueue, prometheus.GaugeValue, float64(pending), "pending"),
		prometheus.MustNewConstMetric(descWebhookQueue, prometheus.GaugeValue, float64(failed), "failed"),
	}, oldest, nil
}

func (c *Collector) replication(ctx context.Context) ([]prometheus.Metric, *time.Time, *time.Time, error) {
	var (
		sequenced, pending int64
		oldest, unseq      *time.Time
	)
	// Counting the feed would read all of it on every node at every refresh: the total is the planner's estimate,
	// the rest is read through indexes (the pending rows are few, behind a partial index).
	var total int64
	if err := c.pool.QueryRow(ctx, `SELECT
			greatest((SELECT reltuples FROM pg_class WHERE oid = 'replication_feed'::regclass), 0)::bigint,
			(SELECT count(*) FROM replication_feed WHERE seq IS NULL),
			(SELECT min(created_at) FROM replication_feed WHERE seq IS NOT NULL),
			(SELECT created_at FROM replication_feed WHERE seq IS NULL ORDER BY id LIMIT 1)`).
		Scan(&total, &pending, &oldest, &unseq); err != nil {
		return nil, nil, nil, err
	}
	sequenced = max(total-pending, 0)
	if oldest == nil || unseq != nil && unseq.Before(*oldest) {
		oldest = unseq
	}
	return []prometheus.Metric{
		prometheus.MustNewConstMetric(descReplRetained, prometheus.GaugeValue, float64(sequenced), "sequenced"),
		prometheus.MustNewConstMetric(descReplRetained, prometheus.GaugeValue, float64(pending), "pending"),
	}, oldest, unseq, nil
}

// age0 is the age of t in seconds, 0 for none.
func age0(t *time.Time) float64 {
	if t == nil {
		return 0
	}
	return max(time.Since(*t).Seconds(), 0)
}

// NewRegistry returns a registry with the process-wide metrics, the Go runtime and process metrics, and extra.
func NewRegistry(extra ...prometheus.Collector) *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(all...)
	reg.MustRegister(extra...)
	return reg
}

// Handler serves reg in the Prometheus exposition format. A scrape is allowed when it sends token as a bearer
// token, or when allow accepts it; with neither a token nor allow, everyone may scrape. allow also reports whether
// the caller signed in, so a signed-in caller it refuses gets 403 rather than a request to sign in.
func Handler(reg *prometheus.Registry, token string, allow func(*http.Request) (ok, signedIn bool), log *slog.Logger) http.Handler {
	h := promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		ErrorLog:      slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		ErrorHandling: promhttp.ContinueOnError,
	})
	if token == "" && allow == nil {
		return h
	}
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(strings.TrimSpace(r.Header.Get("Authorization")))
		if token != "" && subtle.ConstantTimeCompare(got, want) == 1 {
			h.ServeHTTP(w, r)
			return
		}
		ok, signedIn := false, false
		if allow != nil {
			ok, signedIn = allow(r)
		}
		if !ok && signedIn {
			http.Error(w, "scraping metrics needs the metrics token or an admin's credentials", http.StatusForbidden)
			return
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
			http.Error(w, "scraping metrics needs the metrics token or an admin's credentials", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}
