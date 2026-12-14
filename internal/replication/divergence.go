// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// More divergence reasons (replication_divergence.reason).
const (
	// DivergenceUnreplicated is a write an old home made that its successor never acknowledged: listed when the old
	// home is demoted to a replica of the site promoted in its place. The path is parked (never overwritten or
	// deleted by replication) until an administrator resolves the entry.
	DivergenceUnreplicated = "unreplicated"
	// DivergenceRecheck is a path an administrator resolved by taking the home's version: the replica converges it to
	// the home at its next pull, which closes the entry.
	DivergenceRecheck = "recheck"
)

// Resolutions of a divergence entry (replication_divergence.resolution).
const (
	// ResolveHome takes the home's version: the replica converges the path to its home at once (releasing a hold
	// placed at the replica on it).
	ResolveHome = "home"
	// ResolveReplica keeps the replica's version: the path is not converged again while the home holds what it held
	// when the entry was resolved. The next change of the path at the home converges it as usual. To make the
	// replica's version the home's for good, upload it at the home.
	ResolveReplica = "replica"
	// ResolveDiscard closes the entry and changes nothing now: the path follows its home from the next change there,
	// or the next reconcile. An unreplicated entry no longer parks its path: the old home's write there is replaced
	// by the home's version at the next change there, or the next reconcile.
	ResolveDiscard = "discard"
)

// divergenceCounts select a replica x's open divergence, and the paths whose replica version is kept.
const divergenceCounts = `(SELECT count(*) FROM replication_divergence d
		WHERE d.repository_id = x.repository_id AND d.resolved_at IS NULL),
	(SELECT count(DISTINCT d.path) FROM replication_divergence d WHERE d.repository_id = x.repository_id
		AND d.resolution = 'replica' AND NOT d.details ? 'superseded')`

// dbq is what kept and blocked query with: the pool, or a transaction.
type dbq interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Converging a path is refused in its transaction (convergeCheck) when:
var (
	// errPathKept: an administrator kept the replica's version, and the home still holds what it held then.
	errPathKept = errors.New("the replica's version of the path is kept")
	// errPathParked: an unreplicated write of the old home parks the path until it is resolved.
	errPathParked = errors.New("the path is parked as divergence")
	// errNotReplica: the repository was promoted to be the home since the puller read the home's record.
	errNotReplica = errors.New("the repository is no longer a replica: it was promoted")
)

// lockPath takes, until tx ends, the locks that order converging a replica's path with resolving its divergence, and
// with promoting the replica: the repository's row, shared (a promotion updates it), then the path's own lock. It
// reports whether the repository is still a replica.
func lockPath(ctx context.Context, tx pgx.Tx, repoID int64, path string) (bool, error) {
	var replica bool
	err := tx.QueryRow(ctx, `SELECT replication_home IS NOT NULL FROM repositories WHERE id = $1 FOR SHARE`, repoID).
		Scan(&replica)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(
		hashtextextended('replication-path:' || $1::bigint::text || ':' || $2::text, 0))`, repoID, path)
	return replica, err
}

// convergeCheck is the check Apply and ApplyDelete run first in the transaction that converges path to what the
// home holds (homeDigest, "" for none). Under the path's lock, which ResolveDivergence takes too, it refuses a path
// whose replica version an administrator kept (errPathKept) or that an unreplicated write parks (errPathParked):
// checked before the transaction only, a resolution committed in between would be lost. It refuses a repository
// promoted to be the home meanwhile (errNotReplica): the home's change must not land after the promotion, over a
// write made at the new home or a hold placed there.
func (s *Service) convergeCheck(repoID int64, path, homeDigest string) func(context.Context, pgx.Tx) error {
	return func(ctx context.Context, tx pgx.Tx) error {
		if replica, err := lockPath(ctx, tx, repoID, path); err != nil {
			return err
		} else if !replica {
			return errNotReplica
		}
		var local string
		err := tx.QueryRow(ctx, `SELECT blob_digest FROM artifacts WHERE repository_id = $1 AND path = $2`,
			repoID, path).Scan(&local)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if ok, err := kept(ctx, tx, repoID, path, homeDigest, local); err != nil {
			return err
		} else if ok {
			return errPathKept
		}
		if ok, err := blocked(ctx, tx, repoID, path, homeDigest); err != nil {
			return err
		} else if ok {
			return errPathParked
		}
		return nil
	}
}

// kept reports whether an administrator kept the replica's version of path (holding localDigest, "" for none) while
// the home holds homeDigest ("" for none): the path is then left as it is.
func kept(ctx context.Context, q dbq, repoID int64, path, homeDigest, localDigest string) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM replication_divergence WHERE repository_id = $1
			AND path = $2 AND resolution = 'replica' AND NOT details ? 'superseded'
			AND home_digest IS NOT DISTINCT FROM nullif($3, '') AND local_digest IS NOT DISTINCT FROM nullif($4, ''))`,
		repoID, path, homeDigest, localDigest).Scan(&ok)
	return ok, err
}

// blocked reports whether path is parked by an open unreplicated entry (a write of an old home its successor never
// had), recording what the home holds there now (homeDigest, "" for none), which keeping the replica's version
// compares with later; homeSeen marks it as recorded ("" is the home holding nothing, not an unknown).
func blocked(ctx context.Context, q dbq, repoID int64, path, homeDigest string) (bool, error) {
	tag, err := q.Exec(ctx, `UPDATE replication_divergence SET home_digest = nullif($3, ''),
			details = details || '{"homeSeen": true}'
		WHERE repository_id = $1 AND path = $2 AND reason = $4 AND resolved_at IS NULL`,
		repoID, path, homeDigest, DivergenceUnreplicated)
	return tag.RowsAffected() > 0, err
}

// checkEpoch compares the epoch of the home's repository, as a page names it, with the highest the replica has seen:
// a lower one means another site was promoted to be the repository's home since, and the replica refuses to apply
// anything from this one (errDiverged, so it stops until an administrator points it at the current home). A higher
// one, and the home's fence, are recorded.
func (s *Service) checkEpoch(ctx context.Context, row *replicaRow, ref RepositoryRef) error {
	if ref.Epoch < row.homeEpoch {
		return fmt.Errorf("%w: the home's repository %s is at epoch %d, below epoch %d this replica has seen: another "+
			"site was promoted to be its home since, and changes from this one are refused; point the replica at the "+
			"current home (docs/replication-runbook.md)", errDiverged, row.homeRepo, ref.Epoch, row.homeEpoch)
	}
	var fenced *int64
	if ref.Fenced {
		fenced = ref.FencedSeq
	}
	if ref.Epoch == row.homeEpoch && equalSeq(fenced, row.homeFencedSeq) {
		return nil
	}
	if err := s.save(ctx, row, "home_epoch = $3, home_fenced_seq = $4", ref.Epoch, fenced); err != nil {
		return err
	}
	row.homeEpoch, row.homeFencedSeq = ref.Epoch, fenced
	if fenced != nil {
		s.log.Info("replication: the home is fenced; this replica can be promoted once it has applied up to the fence",
			"repository", row.name, "peer", row.peer.Name, "fencedSeq", *fenced, "cursor", row.cursor)
	}
	return nil
}

func equalSeq(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// DivergenceEntry is an entry of the divergence list: a change of a home a replica did not apply, a hold placed at
// the replica, or a write an old home made that its successor never had.
type DivergenceEntry struct {
	ID         int64  `json:"id"`
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Reason     string `json:"reason"`
	// HomeSeq is the seq of the home's change that was not applied, when known.
	HomeSeq *int64 `json:"homeSeq,omitempty"`
	// HomeDigest is what the home holds at the path (as last seen; "" for nothing), LocalDigest what the replica held
	// when the entry was made.
	HomeDigest  string          `json:"homeDigest,omitempty"`
	LocalDigest string          `json:"localDigest,omitempty"`
	Details     json.RawMessage `json:"details,omitempty"`
	DetectedAt  time.Time       `json:"detectedAt"`
	ResolvedAt  *time.Time      `json:"resolvedAt,omitempty"`
	ResolvedBy  string          `json:"resolvedBy,omitempty"`
	// Resolution is how an administrator resolved the entry (home, replica, discarded); empty when replication closed
	// it (the replica caught up with its home) or it is open.
	Resolution string `json:"resolution,omitempty"`
	// Kept is set while the replica's version is kept (resolution replica, the home unchanged since).
	Kept bool `json:"kept"`
	// CurrentDigest is what the replica holds at the path now ("" for nothing), on a single entry.
	CurrentDigest *string `json:"currentDigest,omitempty"`
	// homeSeen: the replica has recorded what the home holds at the path (HomeDigest) for an unreplicated entry.
	homeSeen bool
}

const divergenceColumns = `d.id, r.name, d.path, d.reason, d.home_seq, coalesce(d.home_digest, ''),
	coalesce(d.local_digest, ''), d.details, d.detected_at, d.resolved_at, coalesce(d.resolved_by, ''),
	coalesce(d.resolution, ''), coalesce(d.resolution = 'replica' AND NOT d.details ? 'superseded', false),
	d.details ? 'homeSeen'
	FROM replication_divergence d JOIN repositories r ON r.id = d.repository_id`

func scanDivergence(row pgx.CollectableRow) (*DivergenceEntry, error) {
	var e DivergenceEntry
	err := row.Scan(&e.ID, &e.Repository, &e.Path, &e.Reason, &e.HomeSeq, &e.HomeDigest, &e.LocalDigest, &e.Details,
		&e.DetectedAt, &e.ResolvedAt, &e.ResolvedBy, &e.Resolution, &e.Kept, &e.homeSeen)
	if string(e.Details) == "{}" {
		e.Details = nil
	}
	return &e, err
}

// DivergenceQuery selects divergence entries.
type DivergenceQuery struct {
	// Repository, if set, is the only repository listed.
	Repository string
	// Status is open (the default), resolved, kept or all.
	Status string
	// Reason, if set, is the only reason listed.
	Reason string
	// After is the id to list after (paging); Limit bounds the entries (100 by default, at most 1000).
	After int64
	Limit int
}

// Divergence statuses a query selects.
const (
	DivergenceOpen     = "open"
	DivergenceResolved = "resolved"
	DivergenceKept     = "kept"
	DivergenceAll      = "all"
)

// ListDivergence lists divergence entries by id.
func (s *Service) ListDivergence(ctx context.Context, q DivergenceQuery) ([]*DivergenceEntry, error) {
	where := map[string]string{
		"": "d.resolved_at IS NULL", DivergenceOpen: "d.resolved_at IS NULL",
		DivergenceResolved: "d.resolved_at IS NOT NULL",
		DivergenceKept:     "d.resolution = 'replica' AND NOT d.details ? 'superseded'",
		DivergenceAll:      "true",
	}[q.Status]
	if where == "" {
		return nil, invalid("status must be open, resolved, kept or all")
	}
	switch {
	case q.Limit == 0:
		q.Limit = 100
	case q.Limit < 0:
		return nil, invalid("limit must be positive")
	}
	q.Limit = min(q.Limit, 1000)
	rows, err := s.pool.Query(ctx, "SELECT "+divergenceColumns+` WHERE `+where+`
		AND ($1 = '' OR r.name = $1) AND ($2 = '' OR d.reason = $2) AND d.id > $3 ORDER BY d.id LIMIT $4`,
		q.Repository, q.Reason, q.After, q.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDivergence)
}

// GetDivergence returns one divergence entry, with what the replica holds at its path now.
func (s *Service) GetDivergence(ctx context.Context, id int64) (*DivergenceEntry, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+divergenceColumns+" WHERE d.id = $1", id)
	if err != nil {
		return nil, err
	}
	e, err := pgx.CollectExactlyOneRow(rows, scanDivergence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w divergence entry %d", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	var cur string
	err = s.pool.QueryRow(ctx, `SELECT a.blob_digest FROM artifacts a JOIN repositories r ON r.id = a.repository_id
		WHERE r.name = $1 AND a.path = $2`, e.Repository, e.Path).Scan(&cur)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	e.CurrentDigest = &cur
	return e, nil
}

// ResolveDivergence resolves an open divergence entry as actor: ResolveHome, ResolveReplica or ResolveDiscard. It is
// audited. A hold placed at the replica (reason local_hold) is resolved only by taking the home's version, which
// releases it.
func (s *Service) ResolveDivergence(ctx context.Context, id int64, resolution, actor, ip string) (*DivergenceEntry, error) {
	if resolution != ResolveHome && resolution != ResolveReplica && resolution != ResolveDiscard {
		return nil, invalid("resolution must be home (take the home's version), replica (keep the replica's) or discard")
	}
	var (
		e        *DivergenceEntry
		replica  bool
		released bool
		repoID   int64
	)
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		released = false
		// The path's lock first: it orders this with the puller converging the path, and with other resolutions of
		// the path's entries.
		var (
			lockRepo     int64
			lockPathName string
		)
		err := tx.QueryRow(ctx, `SELECT repository_id, path FROM replication_divergence WHERE id = $1`, id).
			Scan(&lockRepo, &lockPathName)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w divergence entry %d", ErrNotFound, id)
		} else if err != nil {
			return err
		}
		if _, err := lockPath(ctx, tx, lockRepo, lockPathName); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+divergenceColumns+" WHERE d.id = $1 FOR UPDATE OF d", id)
		if err != nil {
			return err
		}
		if e, err = pgx.CollectExactlyOneRow(rows, scanDivergence); errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w divergence entry %d", ErrNotFound, id)
		} else if err != nil {
			return err
		}
		if e.ResolvedAt != nil {
			return fmt.Errorf("%w: divergence entry %d is resolved already", httpx.ErrConflict, id)
		}
		if err := tx.QueryRow(ctx, `SELECT id, replication_home IS NOT NULL FROM repositories WHERE name = $1`,
			e.Repository).Scan(&repoID, &replica); err != nil {
			return err
		}
		if e.Reason == DivergenceLocalHold && resolution != ResolveHome {
			return fmt.Errorf("%w: entry %d is a legal hold placed at this replica: release it, or take the home's "+
				"version (which releases it)", httpx.ErrConflict, id)
		}
		var local string
		if err := tx.QueryRow(ctx, `SELECT blob_digest FROM artifacts WHERE repository_id = $1 AND path = $2`,
			repoID, e.Path).Scan(&local); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		switch resolution {
		case ResolveHome:
			if !replica {
				return fmt.Errorf("%w: repository %s is not a replica (it was promoted): there is no home version to "+
					"take; keep the version here, or discard the entry", httpx.ErrConflict, e.Repository)
			}
			// A hold placed here keeps the home's version out. Only resolving the hold's own entry releases it (audited
			// as a release); another entry of the path waits for the hold to go.
			if held, err := s.artifacts.InTx(tx).LocalHold(ctx, repoID, e.Path); err != nil {
				return err
			} else if held && e.Reason != DivergenceLocalHold {
				return fmt.Errorf("%w: a legal hold placed at this replica holds %s: release it first, or resolve its "+
					"own entry (local_hold) with home, which releases it", httpx.ErrConflict, e.Path)
			} else if held {
				if _, err := s.artifacts.InTx(tx).SetLocalHold(ctx, repoID, e.Path, false); err != nil {
					return err
				}
				released = true
			}
			// Every open entry of the path is resolved; the path is compared with the home at the next pull.
			if _, err := tx.Exec(ctx, `UPDATE replication_divergence SET resolved_at = now(), resolved_by = $3,
					resolution = 'home'
				WHERE repository_id = $1 AND path = $2 AND resolved_at IS NULL`, repoID, e.Path, actor); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, local_digest, details)
				VALUES ($1, $2, $3, nullif($4, ''), jsonb_build_object('resolved', $5::bigint))`,
				repoID, e.Path, DivergenceRecheck, local, id)
			return err
		case ResolveReplica:
			// Keeping the replica's version is measured against what the home holds: until the replica has compared
			// the path with its home, that is not known, and the next change of the home would not be told apart.
			if e.Reason == DivergenceUnreplicated && !e.homeSeen {
				return fmt.Errorf("%w: the replica has not compared %s with its home yet; try again after its next "+
					"pull (resume it if it is paused)", httpx.ErrConflict, e.Path)
			}
			// What the replica holds now, kept while the home holds what the entry last saw there.
			_, err := tx.Exec(ctx, `UPDATE replication_divergence SET resolved_at = now(), resolved_by = $2,
					resolution = 'replica', local_digest = nullif($3, '')
				WHERE id = $1`, id, actor, local)
			if err != nil {
				return err
			}
			// The path's other open entries (not a hold placed here) are settled by the same decision.
			_, err = tx.Exec(ctx, `UPDATE replication_divergence SET resolved_at = now(), resolved_by = $3,
					resolution = 'replica', details = details || '{"superseded": true}'
				WHERE repository_id = $1 AND path = $2 AND resolved_at IS NULL AND reason <> $4`,
				repoID, e.Path, actor, DivergenceLocalHold)
			return err
		default:
			_, err := tx.Exec(ctx, `UPDATE replication_divergence SET resolved_at = now(), resolved_by = $2,
				resolution = 'discarded' WHERE id = $1`, id, actor)
			return err
		}
	})
	if err != nil {
		return nil, err
	}
	if released {
		s.audit(ctx, audit.Entry{Actor: actor, Action: "artifact.release", Target: e.Repository + "/" + e.Path, IP: ip,
			Success: true, Details: map[string]any{"divergence": id}})
	}
	s.audit(ctx, audit.Entry{Actor: actor, Action: "replication.divergence.resolve", Target: e.Repository, IP: ip,
		Success: true, Details: map[string]any{"id": id, "path": e.Path, "reason": e.Reason, "resolution": resolution,
			"homeDigest": e.HomeDigest}})
	if replica {
		s.pull.retryNow(e.Repository)
		s.KickPuller()
	}
	return s.GetDivergence(ctx, id)
}
