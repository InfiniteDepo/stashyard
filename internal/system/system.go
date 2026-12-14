// SPDX-License-Identifier: Apache-2.0

// Package system reports cluster state for the portal's system page: the nodes, storage use and the job queue.
package system

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/usage"
)

// HeartbeatInterval is how often a node refreshes its row in the node registry.
const HeartbeatInterval = 10 * time.Second

// staleAfter is when a node that stopped sending heartbeats counts as down.
const staleAfter = 3 * HeartbeatInterval

// forgetAfter is when a down node's row is removed.
const forgetAfter = 24 * time.Hour

// Features are what this build supports that every node must support before it is used, recorded with each
// heartbeat (nodes.features): FeatureReplication writes the replication feed (ADR 0018); FeatureReplica knows
// replica repositories (local.replica); FeatureFence refuses writes to fenced repositories and knows promoted and
// demoted ones.
var Features = []string{FeatureReplication, FeatureReplica, FeatureFence}

// FeatureReplication means the node writes every change of a replicated repository to the replication feed.
const FeatureReplication = "replication"

// FeatureReplica means the node knows replica repositories (local.replica): it refuses writes to them and keeps the
// setting when it updates the repository.
const FeatureReplica = "replica"

// FeatureFence means the node refuses every change to a repository fenced for a promotion (replication_fenced_at), in
// the transaction that would commit it: a node without it would accept writes a fenced home must not take, so a
// repository is fenced, promoted or demoted only once every live node has it.
const FeatureFence = "replication-fence"

// build identifies this node's build in nodes.features_build: a node of another build that takes over the row
// changes version or commit, and the features recorded no longer count.
func build() string { return buildinfo.Version + " " + buildinfo.Commit }

// Querier runs a query (a pool, a connection or a transaction).
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// NodesWithout lists the live nodes (a heartbeat within the last 30 seconds) whose build does not support feature,
// as "id (version)": nodes of an earlier release during a rolling upgrade.
func NodesWithout(ctx context.Context, q Querier, feature string) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT id || ' (' || version || ')' FROM nodes
		WHERE last_seen > now() - make_interval(secs => $1)
		  AND NOT ($2 = ANY (features) AND features_build = version || ' ' || commit)
		ORDER BY id`, staleAfter.Seconds(), feature)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Heartbeat registers the node and refreshes its row until ctx ends, then removes the row so a clean shutdown does
// not show the node as down.
func Heartbeat(ctx context.Context, pool *pgxpool.Pool, nodeID string, log *slog.Logger) {
	started := time.Now()
	beat := func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := pool.Exec(c, `INSERT INTO nodes (id, version, commit, started_at, features, features_build)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (id) DO UPDATE SET version = excluded.version, commit = excluded.commit,
				started_at = excluded.started_at, last_seen = now(), features = excluded.features,
				features_build = excluded.features_build`,
			nodeID, buildinfo.Version, buildinfo.Commit, started, Features, build())
		if err == nil {
			_, err = pool.Exec(c, "DELETE FROM nodes WHERE last_seen < now() - make_interval(secs => $1)",
				forgetAfter.Seconds())
		}
		if err != nil {
			log.Warn("node heartbeat", "err", err)
		}
	}
	beat()
	t := time.NewTicker(HeartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if _, err := pool.Exec(c, "DELETE FROM nodes WHERE id = $1", nodeID); err != nil {
				log.Warn("node deregister", "err", err)
			}
			return
		case <-t.C:
			beat()
		}
	}
}

// Node is one entry of the node registry.
type Node struct {
	ID        string    `json:"id"`
	Version   string    `json:"version"`
	Commit    string    `json:"commit"`
	StartedAt time.Time `json:"startedAt"`
	LastSeen  time.Time `json:"lastSeen"`
	// Healthy means the node sent a heartbeat recently.
	Healthy bool `json:"healthy"`
}

// Nodes lists the registered nodes.
func Nodes(ctx context.Context, pool *pgxpool.Pool) ([]Node, error) {
	rows, err := pool.Query(ctx, `SELECT id, version, commit, started_at, last_seen,
			last_seen > now() - make_interval(secs => $1)
		FROM nodes ORDER BY id`, staleAfter.Seconds())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Node])
}

// RepoUsage is the storage one repository uses (docs/how-to/storage-quotas.md). Bytes is the logical size: each
// artifact at its full size, even when its content is shared with other artifacts or repositories, so it is what the
// repository would take on its own and does not change when another repository adds or drops the same content.
// The trash is counted apart, and not toward the quota; releases pin artifacts that are counted where they live.
type RepoUsage struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	Kind       string `json:"kind"`
	Artifacts  int64  `json:"artifacts"`
	Bytes      int64  `json:"bytes"`
	TrashItems int64  `json:"trashItems"`
	TrashBytes int64  `json:"trashBytes"`
	// Quota is the repository's limits, if any.
	Quota *quota.Limits `json:"quota,omitempty"`
	// SoftExceeded and HardReached report usage against the limits: over a soft limit, and at or over a hard one
	// (so the next upload that adds anything is refused).
	SoftExceeded bool `json:"softExceeded" db:"-"`
	HardReached  bool `json:"hardReached" db:"-"`
}

func (u *RepoUsage) evaluate() {
	if u.Quota == nil {
		return
	}
	q := u.Quota
	u.SoftExceeded = q.Soft(quota.Usage{Bytes: u.Bytes, Artifacts: u.Artifacts}) != ""
	u.HardReached = (q.HardBytes > 0 && u.Bytes >= q.HardBytes) || (q.HardArtifacts > 0 && u.Artifacts >= q.HardArtifacts)
}

// usageQuery reads the usage kept by the usage triggers (internal/usage): the folded counters plus the deltas not
// folded yet, in one statement, without scanning artifacts.
const usageQuery = `SELECT r.name, r.format, r.kind, coalesce(u.artifacts, 0) + coalesce(d.artifacts, 0),
		coalesce(u.bytes, 0) + coalesce(d.bytes, 0), coalesce(u.trash_items, 0) + coalesce(d.trash_items, 0),
		coalesce(u.trash_bytes, 0) + coalesce(d.trash_bytes, 0), r.config #> '{local,quota}'
	FROM repositories r LEFT JOIN repository_usage u ON u.repository_id = r.id
	LEFT JOIN (` + usage.Pending + `) d ON d.repository_id = r.id`

// RepositoryUsage returns the usage of the repository named name, or pgx.ErrNoRows.
func RepositoryUsage(ctx context.Context, pool *pgxpool.Pool, name string) (*RepoUsage, error) {
	rows, err := pool.Query(ctx, usageQuery+" WHERE r.name = $1", name)
	if err != nil {
		return nil, err
	}
	u, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[RepoUsage])
	if err != nil {
		return nil, err
	}
	u.evaluate()
	return &u, nil
}

// Storage summarizes storage use. Logical bytes count every artifact; stored bytes count each blob once, because
// identical content is stored once however many artifacts share it.
type Storage struct {
	Blobs        int64       `json:"blobs"`
	StoredBytes  int64       `json:"storedBytes"`
	Artifacts    int64       `json:"artifacts"`
	LogicalBytes int64       `json:"logicalBytes"`
	TrashBytes   int64       `json:"trashBytes"`
	Repositories []RepoUsage `json:"repositories"`
}

// StorageUsage computes the storage summary.
func StorageUsage(ctx context.Context, pool *pgxpool.Pool) (*Storage, error) {
	var s Storage
	if err := pool.QueryRow(ctx, "SELECT count(*), coalesce(sum(size), 0)::bigint FROM blobs").
		Scan(&s.Blobs, &s.StoredBytes); err != nil {
		return nil, err
	}
	rows, err := pool.Query(ctx, usageQuery+" ORDER BY 5 DESC, r.name")
	if err != nil {
		return nil, err
	}
	s.Repositories, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RepoUsage])
	if err != nil {
		return nil, err
	}
	for i := range s.Repositories {
		s.Repositories[i].evaluate()
	}
	for _, r := range s.Repositories {
		s.Artifacts += r.Artifacts
		s.LogicalBytes += r.Bytes
		s.TrashBytes += r.TrashBytes
	}
	return &s, nil
}

// JobCount is the number of jobs of one kind in one state.
type JobCount struct {
	Kind  string `json:"kind"`
	State string `json:"state"`
	Count int64  `json:"count"`
}

// Job is one entry of the job queue.
type Job struct {
	ID          int64      `json:"id"`
	Kind        string     `json:"kind"`
	State       string     `json:"state"`
	Attempts    int        `json:"attempts"`
	MaxAttempts int        `json:"maxAttempts"`
	RunAt       time.Time  `json:"runAt"`
	LockedBy    *string    `json:"lockedBy,omitempty"`
	LastError   *string    `json:"lastError,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	FinishedAt  *time.Time `json:"finishedAt,omitempty"`
}

// Jobs is the job queue summary.
type Jobs struct {
	Counts []JobCount `json:"counts"`
	Jobs   []Job      `json:"jobs"`
}

// JobQueue counts jobs by kind and state and lists the most recent ones, optionally in one state only.
func JobQueue(ctx context.Context, pool *pgxpool.Pool, state string, limit int) (*Jobs, error) {
	rows, err := pool.Query(ctx, "SELECT kind, state, count(*) FROM jobs GROUP BY kind, state ORDER BY kind, state")
	if err != nil {
		return nil, err
	}
	var out Jobs
	if out.Counts, err = pgx.CollectRows(rows, pgx.RowToStructByPos[JobCount]); err != nil {
		return nil, err
	}
	rows, err = pool.Query(ctx, `SELECT id, kind, state, attempts, max_attempts, run_at, locked_by, last_error,
			created_at, finished_at
		FROM jobs WHERE $1 = '' OR state = $1 ORDER BY id DESC LIMIT $2`, state, limit)
	if err != nil {
		return nil, err
	}
	if out.Jobs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Job]); err != nil {
		return nil, err
	}
	return &out, nil
}
