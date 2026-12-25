// SPDX-License-Identifier: Apache-2.0

// Package metrics defines Stashyard's Prometheus metrics (docs/observability.md). The counters and histograms are
// process-wide and updated where the work happens; the gauges that read cluster state (database pool, job queue,
// storage usage) are collected per node at scrape time by a Collector.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/infinitedepo/stashyard/internal/db"
)

const namespace = "stashyard"

// Latency buckets in seconds: from a cached metadata hit (milliseconds) to a multi-GB layer upload (minutes).
var durationBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60, 120, 300}

var (
	// HTTPRequests counts finished HTTP requests.
	HTTPRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "http_requests_total",
		Help: "HTTP requests by handler, format, repository, repository kind, method and status code.",
	}, []string{"handler", "format", "repository", "kind", "method", "code"})
	// HTTPDuration observes request latency, from the request line to the last byte of the response.
	HTTPDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "http_request_duration_seconds",
		Help:    "HTTP request latency by handler, format, repository kind and method.",
		Buckets: durationBuckets,
	}, []string{"handler", "format", "kind", "method"})
	// HTTPResponseBytes counts response body bytes.
	HTTPResponseBytes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "http_response_bytes_total",
		Help: "HTTP response body bytes by handler, format and repository kind.",
	}, []string{"handler", "format", "kind"})
	// HTTPInFlight is the number of requests being served.
	HTTPInFlight = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "http_requests_in_flight",
		Help: "HTTP requests being served.",
	})

	// CacheRequests counts successful requests to remote and virtual repositories, by whether this node had to
	// contact an upstream to answer (miss) or not (hit).
	CacheRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "cache_requests_total",
		Help: "Successful requests to remote and virtual repositories by result (hit: served without contacting an upstream).",
	}, []string{"format", "repository", "result"})

	// UpstreamRequests counts single HTTP requests to upstreams, by result (the status class, or "error").
	UpstreamRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_requests_total",
		Help: "HTTP requests to upstreams by upstream (the remote repository), method and result (2xx, 3xx, 4xx, 5xx or error).",
	}, []string{"upstream", "method", "result"})
	// UpstreamDuration observes the time to an upstream's response headers.
	UpstreamDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "upstream_request_duration_seconds",
		Help:    "Time to an upstream's response headers by upstream (the remote repository).",
		Buckets: durationBuckets,
	}, []string{"upstream"})
	// UpstreamRetries counts retried upstream downloads and resumed bodies.
	UpstreamRetries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_retries_total",
		Help: "Upstream requests retried after a transient failure, and bodies resumed with a Range request, by upstream (the remote repository).",
	}, []string{"upstream"})
	// UpstreamFetches counts upstream fetches (all attempts of one download or document) by outcome.
	UpstreamFetches = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_fetches_total",
		Help: "Upstream fetches (with their retries) by upstream (the remote repository) and result: ok, not_found, auth, canceled or error.",
	}, []string{"upstream", "result"})
	// UpstreamBytes counts bytes received from upstreams.
	UpstreamBytes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_received_bytes_total",
		Help: "Response body bytes received from upstreams by upstream (the remote repository).",
	}, []string{"upstream"})
	// UpstreamShared counts callers that did not fetch themselves because another one was already fetching
	// the same file: on this node (node) or on another node (cluster).
	UpstreamShared = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_singleflight_shared_total",
		Help: "Fetches answered by another caller's fetch of the same file, on this node (scope=node) or another (scope=cluster).",
	}, []string{"scope"})

	// UpstreamErrorPages counts HTTP 200 answers recognised as an upstream error page (such as a rate-limit page)
	// instead of the file, which are never cached: a known rate-limit page is handled like a 429, any other like a 502.
	UpstreamErrorPages = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_error_pages_total",
		Help: "HTTP 200 answers recognised as an error page (such as a rate-limit page) instead of the file, by upstream (the remote repository); never cached.",
	}, []string{"upstream"})
	// UpstreamRateLimited counts upstream answers that rate limit Stashyard (429, 503, or an error page handled as
	// a 429), by the host the request went to: the hosts of the remotes' URLs and fileHosts, at most 100 of them
	// (any further host is "other").
	UpstreamRateLimited = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_rate_limited_total",
		Help: "Upstream answers that rate limit Stashyard (HTTP 429, 503, or a known rate-limit page), by upstream host.",
	}, []string{"host"})
	// UpstreamUnverified counts immutable files cached without checking an upstream checksum because the upstream
	// publishes none for them (it answered 404 or 410 for every checksum file).
	UpstreamUnverified = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "upstream_unverified_total",
		Help: "Files cached from an upstream that publishes no checksum for them (404 or 410 on every checksum file), by format and upstream (the remote repository).",
	}, []string{"format", "upstream"})

	// StorageOps counts object store operations.
	StorageOps = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "storage_operations_total",
		Help: "Object store operations by operation and result (ok, not_found, error).",
	}, []string{"operation", "result"})
	// StorageDuration observes object store operation latency (for get, until the object is open).
	StorageDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "storage_operation_duration_seconds",
		Help:    "Object store operation latency by operation (get: until the object is open; put: the whole upload).",
		Buckets: durationBuckets,
	}, []string{"operation"})
	// StorageWrittenBytes counts bytes written to the object store.
	StorageWrittenBytes = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "storage_written_bytes_total",
		Help: "Bytes written to the object store.",
	})

	// BlobCacheRequests counts blob reads looked up in the local disk cache, by result (hit or miss).
	BlobCacheRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "blob_cache_requests_total",
		Help: "Blob reads looked up in this node's disk cache by result (hit, miss).",
	}, []string{"result"})
	// BlobCacheEvictions counts blobs evicted from the local disk cache to stay under its size cap.
	BlobCacheEvictions = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "blob_cache_evictions_total",
		Help: "Blobs evicted from this node's disk cache to stay under its size cap.",
	})
	// BlobCacheBytes is the disk space the local blob cache uses, including space reserved by fills in progress.
	BlobCacheBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "blob_cache_bytes",
		Help: "Bytes in this node's disk cache, including space reserved by fills in progress.",
	})
	// BlobCacheEntries is the number of blobs in the local disk cache.
	BlobCacheEntries = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "blob_cache_entries",
		Help: "Blobs in this node's disk cache.",
	})
	// BlobCacheDiscarded counts cached files removed because they could not be trusted, by reason: size (not the
	// blob's size, such as a file cut short by a crash), digest (content that does not match on its first read after
	// a restart) or unreadable.
	BlobCacheDiscarded = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "blob_cache_discarded_total",
		Help: "Cached files this node removed because they could not be trusted, by reason (size, digest, unreadable).",
	}, []string{"reason"})

	// JobRuns counts background job runs on this node.
	JobRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "job_runs_total",
		Help: "Background job runs on this node by kind and result (succeeded, retry, failed, released, lease_lost).",
	}, []string{"kind", "result"})
	// JobDuration observes background job run time.
	JobDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "job_duration_seconds",
		Help:    "Background job run time by kind.",
		Buckets: durationBuckets,
	}, []string{"kind"})

	// Exports counts export attempts on this node (docs/how-to/export-targets.md).
	Exports = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "exports_total",
		Help: "Exports of files to export targets run on this node by result (succeeded, skipped, retry, failed, released, lease_lost).",
	}, []string{"result"})

	// WebhookDeliveries counts webhook delivery attempts on this node (docs/how-to/webhooks.md).
	WebhookDeliveries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "webhook_deliveries_total",
		Help: "Webhook delivery attempts made on this node by result (succeeded, retry, failed, released, lease_lost).",
	}, []string{"result"})

	// MCPToolCalls counts MCP tool calls (internal/mcp), by tool and outcome.
	MCPToolCalls = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "mcp_tool_calls_total",
		Help: "MCP tool calls by tool and outcome (ok; error: a mistake or something missing; internal: a server error).",
	}, []string{"tool", "outcome"})

	// VulnDecisions counts vulnerability gate decisions on downloads.
	VulnDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "vuln_gate_decisions_total",
		Help: "Vulnerability gate decisions on downloads by repository and outcome (allowed, reported, blocked, error).",
	}, []string{"repository", "outcome"})
	// VulnUnplaced counts downloads of distribution packages the vulnerability gate could not check.
	VulnUnplaced = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "vuln_gate_unplaced_total",
		Help: "Downloads of distribution packages (deb, apk, rpm) the vulnerability gate could not check, as their " +
			"package URL names no distribution release, by repository and package type. Set the distribution of the " +
			"repository that holds them.",
	}, []string{"repository", "type"})
	// IdPRefreshFailures counts OIDC refresh-token checks that failed for another reason than the provider
	// refusing the token (the provider down, a network error): those users are not confirmed, so the inactivity
	// limit still applies to them.
	IdPRefreshFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "idp_refresh_failures_total",
		Help: "OIDC refresh-token checks (refreshCheck) that failed without the provider refusing the token, by provider.",
	}, []string{"provider"})
	// SCIMRequests counts SCIM provisioning requests (docs/how-to/scim.md) by the provider whose token made them,
	// the resource and the status: a provider whose count stops growing has stopped provisioning.
	SCIMRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "scim_requests_total",
		Help: "SCIM provisioning requests, by provider (empty when the token was refused), resource, method and status code.",
	}, []string{"provider", "resource", "method", "code"})
	// ReplicationRequests counts requests of peer sites to the replication API (docs/replication.md): a peer
	// whose count stops growing has stopped pulling.
	ReplicationRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_requests_total",
		Help: "Requests to the replication API, by peer (empty when the key was refused), endpoint and status code.",
	}, []string{"peer", "endpoint", "code"})
	// ReplicationBytes counts blob bytes sent to peer sites.
	ReplicationBytes = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_sent_bytes_total",
		Help: "Blob bytes this node sent to peer sites through the replication API.",
	})
	// ReplicationSequenced counts feed rows the sequencer numbered on this node.
	ReplicationSequenced = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_sequenced_total",
		Help: "Replication feed rows the sequencer numbered while it ran on this node.",
	})
	// ReplicationPruned counts feed rows retention deleted, by reason.
	ReplicationPruned = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_feed_pruned_total",
		Help: "Replication feed rows deleted by retention on this node, by reason (read: every peer following the repository had read them; " +
			"expired: older than replication.feedRetention, so a peer that had not read them must resync).",
	}, []string{"reason"})
	// ReplicationFeedRestarts counts the times the sequencer started a new feed because the database server is not
	// the one the feed ran on (a restore, or a failover): every peer then resyncs.
	ReplicationFeedRestarts = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_feed_restarts_total",
		Help: "Times the sequencer on this node started a new replication feed because the database server changed (a restore or a failover); every peer resyncs.",
	})
	// ReplicationIdentityUnverified is 1 while this node runs the sequencer without being able to read part of the
	// database server's identity (pg_control_system() or the WAL timeline): a restore or failover may go unnoticed.
	ReplicationIdentityUnverified = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "replication_feed_identity_unverified",
		Help: "1 while the replication sequencer on this node cannot read part of the database server's identity (system identifier or WAL timeline), so a restore or failover could reuse seqs unnoticed.",
	})
	// ReplicationApplied counts the changes a replica's puller applied on this node, by result.
	ReplicationApplied = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_applied_total",
		Help: "Changes the replication puller on this node applied to replicas, by result (applied, deleted, unchanged, parked: a hold or release at the replica kept it as divergence, failed).",
	}, []string{"result"})
	// ReplicationReceivedBytes counts blob bytes this node received from home sites.
	ReplicationReceivedBytes = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_bytes_total",
		Help: "Blob bytes this node received from home sites for replicas.",
	})
	// ReplicationDigestMismatch counts blobs from a home whose content did not match their digest or size: never
	// committed.
	ReplicationDigestMismatch = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_digest_mismatch_total",
		Help: "Blobs received from home sites whose content did not match their digest or size; never committed.",
	})
	// ReplicationResyncs counts the replicas the puller on this node started again from a snapshot, by reason.
	ReplicationResyncs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_resyncs_total",
		Help: "Replicas resynced from a snapshot by the puller on this node because the home refused their cursor, by reason (the home's error code).",
	}, []string{"reason"})
	// ReplicationLinkKeyFailures counts the times a replica on this node could not open its home's signing material
	// with the link key it holds for the peer, by peer.
	ReplicationLinkKeyFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "replication_link_key_failures_total",
		Help: "Times the puller on this node could not open a home's signing material with the link key it holds for the peer (none, or not the home's), by peer.",
	}, []string{"peer"})
	// BlobChecksumsFilled counts blobs the blob.checksums job gave a SHA-1 and MD5 on this node (ADR 0020).
	BlobChecksumsFilled = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "blob_checksums_filled_total",
		Help: "Blobs stored before checksums were recorded at ingest that the blob.checksums job on this node gave a SHA-1 and MD5.",
	})
	// BlobChecksumsFailed counts blobs the blob.checksums job could not read, by reason; each is skipped until the
	// retry interval has passed.
	BlobChecksumsFailed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "blob_checksums_failed_total",
		Help: "Blobs the blob.checksums job on this node could not read, by reason (missing: no object; unreadable: a read error or content not matching its digest).",
	}, []string{"reason"})
	// QuotaRefusals counts uploads refused by a repository's hard quota (docs/how-to/storage-quotas.md).
	QuotaRefusals = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "quota_refusals_total",
		Help: "Uploads refused because they would take the repository over a hard quota, by repository and limit (bytes, artifacts).",
	}, []string{"repository", "limit"})
	// QuotaWarnings counts uploads that left a repository over a soft quota.
	QuotaWarnings = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "quota_warnings_total",
		Help: "Uploads stored that left the repository over a soft quota, by repository.",
	}, []string{"repository"})
	// VulnScanDuration observes container image scans.
	VulnScanDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "vuln_image_scan_duration_seconds",
		Help:    "Container image scan time by scanner and result (ok, error).",
		Buckets: []float64{.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600},
	}, []string{"scanner", "result"})
	// VulnArchiveScanDuration observes package archive content scans.
	VulnArchiveScanDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "vuln_archive_scan_duration_seconds",
		Help:    "Package archive content scan time by scanner and result (ok, error, skipped: over the limits or unsafe).",
		Buckets: []float64{.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600},
	}, []string{"scanner", "result"})
	// VulnTrivyDBRefreshes counts Trivy DB refreshes by result.
	VulnTrivyDBRefreshes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "vuln_trivydb_refreshes_total",
		Help: "Trivy DB refreshes by result (imported, unchanged, error).",
	}, []string{"result"})
	// VulnTrivyDBImportDuration observes the phases of a Trivy DB import.
	VulnTrivyDBImportDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "vuln_trivydb_import_duration_seconds",
		Help:    "Trivy DB import time by phase (download; stage, without the feeds' lock; swap, holding it).",
		Buckets: []float64{.1, .5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600},
	}, []string{"phase"})
)

// ForgetRepository drops the per-repository series of counters a deleted repository no longer adds to, so a
// repository created later under the same name starts from zero.
func ForgetRepository(name string) {
	l := prometheus.Labels{"repository": name}
	QuotaRefusals.DeletePartialMatch(l)
	QuotaWarnings.DeletePartialMatch(l)
}

// all is every process-wide metric.
var all = []prometheus.Collector{
	HTTPRequests, HTTPDuration, HTTPResponseBytes, HTTPInFlight, CacheRequests,
	UpstreamRequests, UpstreamDuration, UpstreamRetries, UpstreamFetches, UpstreamBytes, UpstreamShared,
	UpstreamErrorPages, UpstreamRateLimited, UpstreamUnverified,
	StorageOps, StorageDuration, StorageWrittenBytes,
	BlobCacheRequests, BlobCacheEvictions, BlobCacheBytes, BlobCacheEntries, BlobCacheDiscarded, JobRuns, JobDuration, Exports, WebhookDeliveries, MCPToolCalls, VulnDecisions, VulnUnplaced,
	VulnScanDuration, VulnArchiveScanDuration, VulnTrivyDBRefreshes, VulnTrivyDBImportDuration, IdPRefreshFailures,
	SCIMRequests, ReplicationRequests, ReplicationBytes, ReplicationSequenced, ReplicationPruned,
	ReplicationFeedRestarts, ReplicationIdentityUnverified, ReplicationApplied, ReplicationReceivedBytes,
	ReplicationDigestMismatch, ReplicationResyncs, ReplicationLinkKeyFailures, QuotaRefusals, QuotaWarnings,
	BlobChecksumsFilled, BlobChecksumsFailed,
	db.Retries, db.PoolResets, db.WaitingForWritable, db.WritableProbeFailures,
}
