// SPDX-License-Identifier: Apache-2.0

// Package replication is the home side of cross-site replication (ADR 0018, docs/replication.md).
//
// A repository with local.replication enabled has this site as its home: the only site that accepts writes to it.
// Every change of such a repository (new content, a delete, a change of its legal hold, properties or metadata, a
// change of its definition, its deletion) is written to replication_feed in the transaction that commits it, by the
// artifact and repository hooks here, so a committed change is never left out of the feed and a rolled-back one
// never enters it.
//
// Feed rows are numbered twice. Their id follows insert order, which is not commit order: a transaction that
// inserted first may commit last, and a reader paging by id would step over it. A sequencer that runs on one node
// at a time (the node holding a cluster-wide advisory lock, ADR 0006) therefore stamps each row, once it is visible,
// with seq: one more than the last seq handed out, so seq has no gaps and grows in the order rows become visible.
// Peers page by seq, and never see a row before it has one.
//
// Peers authenticate with a replication key (syr_...), which serves only the replication API (/api/replication/v1)
// and only the repositories that name its peer in local.replication.peers. They read the feed of a repository,
// the current record of a path, a snapshot of every record (to start, and to resync), and blobs by digest. A peer
// follows a repository's feed from a cursor it gets by starting a snapshot, and loses when the repository stops
// granting it. Each feed request reports the cursor; retention deletes a row once every cursor of its repository
// has read it, or once it is older than replication.feedRetention, and raises the cursors' floor, so a cursor below a
// deleted row resyncs instead of skipping it.
package replication

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Protocol is the version of the replication protocol this site speaks: the /api/replication/v1 paths, the
// documents they return and the event types. Peers stop at an event type or version they do not know.
const Protocol = 1

// Event types of the feed.
const (
	// EventPut: new content at a path (an upload, an overwrite, a restore from the trash).
	EventPut = "artifact.put"
	// EventDelete: the path was deleted (by a client, or by cleanup).
	EventDelete = "artifact.delete"
	// EventUpdate: the artifact at the path kept its content and changed its legal hold, properties, metadata or
	// package URL.
	EventUpdate = "artifact.update"
	// EventRepositoryUpdate: the repository was created or its definition changed.
	EventRepositoryUpdate = "repository.update"
	// EventRepositoryDelete: the repository was deleted, with everything in it.
	EventRepositoryDelete = "repository.delete"
)

// Events lists the event types of this protocol version.
var Events = []string{EventPut, EventDelete, EventUpdate, EventRepositoryUpdate, EventRepositoryDelete}

// DefaultRetention is how long feed rows stay when a peer does not read them (replication.feedRetention).
const DefaultRetention = 7 * 24 * time.Hour

// PruneJobKind is the scheduled job that applies feed retention.
const PruneJobKind = "replication.prune"

// Options configures a Service.
type Options struct {
	// Retention is how long a feed row stays when a peer it names has not read it; DefaultRetention if 0.
	Retention time.Duration
	// Poll is how often the sequencer looks for rows to stamp when it is not woken; 1s if 0.
	Poll time.Duration
	// LeaderRetry is how often a node that is not the sequencer tries to become it; 5s if 0.
	LeaderRetry time.Duration
	// Audit records key use; nil records nothing.
	Audit *audit.Log
	// ClientIP returns a request's client address, for the audit log.
	ClientIP func(*http.Request) string
	Logger   *slog.Logger

	// The replica side: pulling the repositories whose home is a peer site (puller.go).

	// AllowInsecureHTTP lets a peer's URL be plain http (tests; never in production).
	AllowInsecureHTTP bool
	// PullInterval is how often the puller looks for changes when it is idle; DefaultPullInterval if 0.
	PullInterval time.Duration
	// AutoResync resyncs a replica from a snapshot when its home refuses its cursor (410), with an alert and an
	// audit entry; without it the replica stops as diverged until an admin resyncs it.
	AutoResync bool
	// ReconcileInterval is how often a live replica compares itself with its home's snapshot and repairs what
	// differs; 0 never.
	ReconcileInterval time.Duration
	// TrashRetention keeps the deletions a replica applies in its trash this long; 0 deletes them outright.
	TrashRetention time.Duration
	// MaxBackoff bounds the wait between failed pulls of a replica; DefaultMaxBackoff if 0. After StallAfter
	// failures in a row (DefaultStallAfter if 0) the replica shows as stalled, and is still retried.
	MaxBackoff time.Duration
	StallAfter int
	// Prefetch is how many blobs a replica fetches at once ahead of applying; DefaultPrefetch if 0.
	Prefetch int
	// PeerTimeout bounds each step of a request to a peer site: connecting (with TLS), waiting for its answer's
	// headers, and a blob transfer delivering no bytes; a document as a whole gets twice as long. DefaultPeerTimeout
	// if 0. A cut link (packets dropped) shows on every replica of the peer within PartitionDetectionBound.
	PeerTimeout time.Duration
	// ClientCert, if set, is presented to homes (mTLS).
	ClientCert *tls.Certificate
}

// Defaults of the replica side.
const (
	DefaultPullInterval      = 2 * time.Second
	DefaultReconcileInterval = 6 * time.Hour
	DefaultTrashRetention    = 30 * 24 * time.Hour
	DefaultMaxBackoff        = 5 * time.Minute
	DefaultStallAfter        = 6
	DefaultPrefetch          = 4
	DefaultPeerTimeout       = 30 * time.Second
)

// PartitionDetectionBound is the longest a replica takes to show a failed pull (lastError) after the link to its home
// site is cut, dropping packets. It holds per peer: replicas of other peers that are slow to answer delay the round,
// as they always do. A request in flight fails within a document's timeout (twice peerTimeout); a probe of the
// peer's info, within peerTimeout, confirms that the peer is down (rather than one repository slow), and the round
// then records the failure for the peer's other replicas at once; in the next round, after pullInterval, the first
// request to the peer fails to connect within peerTimeout, and the rest of that peer's replicas with it.
func PartitionDetectionBound(peerTimeout, pullInterval time.Duration) time.Duration {
	return 4*peerTimeout + pullInterval
}

// Service writes the replication feed, sequences and prunes it, stores peers and their keys, and serves the
// replication API.
type Service struct {
	pool      *pgxpool.Pool
	repos     *repo.Store
	artifacts *artifact.Store
	blobs     *blob.Store
	opts      Options
	log       *slog.Logger
	wake      chan struct{}
	leading   atomic.Bool
	refusals  *refusals
	pull      *puller

	// stamped, in tests, runs in a stamping transaction after the rows are numbered and before the counter moves.
	stamped func(ctx context.Context, tx pgx.Tx)
	// promoting, in tests, runs in a promotion's transaction once the promotion is made, with the transaction's id:
	// after the id's capture and before the COMMIT.
	promoting func(ctx context.Context, txid int64) error
}

// New returns a Service.
func New(pool *pgxpool.Pool, repos *repo.Store, artifacts *artifact.Store, blobs *blob.Store, opts Options) *Service {
	if opts.Retention <= 0 {
		opts.Retention = DefaultRetention
	}
	if opts.Poll <= 0 {
		opts.Poll = time.Second
	}
	if opts.LeaderRetry <= 0 {
		opts.LeaderRetry = 5 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.ClientIP == nil {
		opts.ClientIP = func(r *http.Request) string { return r.RemoteAddr }
	}
	if opts.PullInterval <= 0 {
		opts.PullInterval = DefaultPullInterval
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = DefaultMaxBackoff
	}
	if opts.PeerTimeout <= 0 {
		opts.PeerTimeout = DefaultPeerTimeout
	}
	if opts.StallAfter <= 0 {
		opts.StallAfter = DefaultStallAfter
	}
	if opts.Prefetch <= 0 {
		opts.Prefetch = DefaultPrefetch
	}
	if opts.TrashRetention <= 0 {
		opts.TrashRetention = DefaultTrashRetention
	}
	return &Service{pool: pool, repos: repos, artifacts: artifacts, blobs: blobs, opts: opts, log: opts.Logger,
		wake: make(chan struct{}, 1), refusals: newRefusals(), pull: newPuller()}
}

// Retention returns how long unread feed rows stay.
func (s *Service) Retention() time.Duration { return s.opts.Retention }

// Errors.
var (
	// ErrNotFound is returned for a peer, key or repository that does not exist (or is not granted to the peer).
	ErrNotFound = fmt.Errorf("%w: replication", httpx.ErrNotFound)
	// ErrExists is returned when creating a peer whose name is taken.
	ErrExists = fmt.Errorf("%w: a replication peer of that name exists", httpx.ErrConflict)
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{httpx.ErrBadRequest}, args...)...)
}

// bg is a short context for bookkeeping that must not fail with the request.
func bg(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
}
