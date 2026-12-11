// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"context"
	"crypto/subtle"
	"log/slog"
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

// clusterTTL is how long the cluster-wide gauges read from the database are reused, so frequent scrapes by
// several Prometheus servers do not each scan the artifact and job tables.
const clusterTTL = 30 * time.Second

func desc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc(namespace+"_"+name, help, labels, nil)
}

var (
	descInfo          = desc("build_info", "Always 1; the labels carry the version and commit of this node.", "version", "commit")
	descPoolConns     = desc("db_pool_connections", "Database pool connections by state.", "state")
	descPoolMax       = desc("db_pool_max_connections", "Database pool size limit.")
	descPoolAcquires  = desc("db_pool_acquires_total", "Connections acquired from the database pool.")
	descPoolEmpty     = desc("db_pool_empty_acquires_total", "Acquires that had to wait for a connection because none was idle.")
	descPoolCanceled  = desc("db_pool_canceled_acquires_total", "Acquires canceled while waiting for a connection.")
	descPoolWait      = desc("db_pool_acquire_seconds_total", "Total time spent acquiring database connections.")
	descJobs          = desc("jobs", "Jobs in the cluster-wide queue by kind and state (queued, running, failed).", "kind", "state")
	descJobsOldest    = desc("jobs_oldest_queued_seconds", "Age of the oldest job that is due and waiting for a worker (0 when none).")
	descStoredBytes   = desc("storage_stored_bytes", "Bytes in the object store, counting each distinct blob once.")
	descBlobs         = desc("storage_blobs", "Distinct blobs in the object store.")
	descRepoArtifacts = desc("repository_artifacts", "Artifacts per repository.", "repository", "format", "kind")
	descRepoBytes     = desc("repository_bytes", "Logical bytes per repository (shared content counted in each).", "repository", "format", "kind")
	descRepoTrash     = desc("repository_trash_bytes", "Bytes in each repository's trash.", "repository", "format", "kind")
)

// Collector reports a node's database pool and the cluster's job queue and storage usage.
type Collector struct {
	pool *pgxpool.Pool
	log  *slog.Logger

	mu      sync.Mutex
	at      time.Time
	cluster []prometheus.Metric
}

// NewCollector returns a Collector reading pool.
func NewCollector(pool *pgxpool.Pool, log *slog.Logger) *Collector {
	return &Collector{pool: pool, log: log}
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descInfo, descPoolConns, descPoolMax, descPoolAcquires, descPoolEmpty,
		descPoolCanceled, descPoolWait, descJobs, descJobsOldest, descStoredBytes, descBlobs, descRepoArtifacts,
		descRepoBytes, descRepoTrash} {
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
	for _, m := range c.clusterMetrics() {
		ch <- m
	}
}

// clusterMetrics returns the job queue and storage gauges, read from the database at most once per clusterTTL.
func (c *Collector) clusterMetrics() []prometheus.Metric {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cluster != nil && time.Since(c.at) < clusterTTL {
		return c.cluster
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out []prometheus.Metric
	jobs, err := c.jobs(ctx)
	if err != nil {
		c.log.Warn("metrics: read job queue", "err", err)
	}
	out = append(out, jobs...)
	if u, err := system.StorageUsage(ctx, c.pool); err != nil {
		c.log.Warn("metrics: read storage usage", "err", err)
	} else {
		out = append(out,
			prometheus.MustNewConstMetric(descStoredBytes, prometheus.GaugeValue, float64(u.StoredBytes)),
			prometheus.MustNewConstMetric(descBlobs, prometheus.GaugeValue, float64(u.Blobs)))
		for _, r := range u.Repositories {
			out = append(out,
				prometheus.MustNewConstMetric(descRepoArtifacts, prometheus.GaugeValue, float64(r.Artifacts), r.Repository, r.Format, r.Kind),
				prometheus.MustNewConstMetric(descRepoBytes, prometheus.GaugeValue, float64(r.Bytes), r.Repository, r.Format, r.Kind),
				prometheus.MustNewConstMetric(descRepoTrash, prometheus.GaugeValue, float64(r.TrashBytes), r.Repository, r.Format, r.Kind))
		}
	}
	c.cluster, c.at = out, time.Now()
	return out
}

func (c *Collector) jobs(ctx context.Context) ([]prometheus.Metric, error) {
	rows, err := c.pool.Query(ctx, `SELECT kind, state, count(*) FROM jobs
		WHERE state IN ('queued', 'running', 'failed') GROUP BY kind, state`)
	if err != nil {
		return nil, err
	}
	counts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[system.JobCount])
	if err != nil {
		return nil, err
	}
	var out []prometheus.Metric
	for _, jc := range counts {
		out = append(out, prometheus.MustNewConstMetric(descJobs, prometheus.GaugeValue, float64(jc.Count), jc.Kind, jc.State))
	}
	var oldest float64
	if err := c.pool.QueryRow(ctx, `SELECT coalesce(extract(epoch FROM now() - min(run_at)), 0)::float8 FROM jobs
		WHERE state = 'queued' AND run_at <= now()`).Scan(&oldest); err != nil {
		return out, err
	}
	return append(out, prometheus.MustNewConstMetric(descJobsOldest, prometheus.GaugeValue, oldest)), nil
}

// NewRegistry returns a registry with the process-wide metrics, the Go runtime and process metrics, and extra.
func NewRegistry(extra ...prometheus.Collector) *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(all...)
	reg.MustRegister(extra...)
	return reg
}

// Handler serves reg in the Prometheus exposition format. With a token, scrapes must send it as a bearer token.
func Handler(reg *prometheus.Registry, token string, log *slog.Logger) http.Handler {
	h := promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		ErrorLog:      slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		ErrorHandling: promhttp.ContinueOnError,
	})
	if token == "" {
		return h
	}
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(strings.TrimSpace(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
			http.Error(w, "metrics need the configured bearer token", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}
