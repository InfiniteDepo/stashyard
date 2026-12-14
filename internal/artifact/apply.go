// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
)

// Replicated is the state of an artifact at its home site (ADR 0018), which Apply gives the replica's copy.
type Replicated struct {
	ContentType string
	Metadata    json.RawMessage
	Package     *Package
	UploadedBy  string
	// CreatedAt and UpdatedAt are the home's, so what is derived from them (index dates) matches the home.
	CreatedAt, UpdatedAt time.Time
	LegalHold            bool
	Properties           map[string]string
}

// ApplyOptions configures Apply and ApplyDelete.
type ApplyOptions struct {
	// ReleaseHold lets a change replace or delete an artifact under a legal hold the home placed (copied to the
	// replica with the artifact): the change is the home's. Without it a held artifact is not changed (ErrHeld). A
	// hold placed at the replica itself (SetLocalHold) always wins: the change is refused with ErrLocalHold.
	ReleaseHold bool
	// Check, if set, runs first in the transaction that applies the change, before the artifact's row is locked; an
	// error from it refuses the change.
	Check func(ctx context.Context, tx pgx.Tx) error
}

var (
	// ErrLocalHold refuses a change of the home to an artifact under a legal hold placed at the replica itself.
	ErrLocalHold = fmt.Errorf("%w placed at this site", ErrHeld)
	// ErrHomeHold refuses releasing, at a replica, a legal hold its home placed: only the home can release it.
	ErrHomeHold = fmt.Errorf("%w placed at the repository's home site, which alone can release it", ErrHeld)
)

// SetLocalHold places or releases a legal hold of a replica's own on the artifact at path (docs/replication.md). A
// hold placed this way wins over the home's changes (see ApplyOptions); placing one where the home's hold already
// holds the artifact makes it the replica's too. Only such a hold can be released here: releasing a hold the home
// placed fails with ErrHomeHold. Releasing an artifact not held does nothing.
func (s *Store) SetLocalHold(ctx context.Context, repoID int64, path string, hold bool) (*Artifact, error) {
	return s.setHold(ctx, repoID, path, func(tx pgx.Tx) (*Artifact, error) {
		var held, local bool
		if err := tx.QueryRow(ctx, `SELECT legal_hold, local_hold FROM artifacts WHERE repository_id = $1 AND path = $2
			FOR UPDATE`, repoID, path).Scan(&held, &local); err != nil {
			return nil, err
		}
		if !hold && held && !local {
			return nil, fmt.Errorf("%w: %s", ErrHomeHold, path)
		}
		return scan(tx.QueryRow(ctx, `UPDATE artifacts SET legal_hold = $3, local_hold = $3
			WHERE repository_id = $1 AND path = $2 RETURNING `+columns, repoID, path, hold))
	})
}

// LocalHold reports whether a legal hold placed at the replica itself holds the artifact at path.
func (s *Store) LocalHold(ctx context.Context, repoID int64, path string) (bool, error) {
	var local bool
	err := s.q.QueryRow(ctx, "SELECT local_hold FROM artifacts WHERE repository_id = $1 AND path = $2",
		repoID, path).Scan(&local)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return local, err
}

// Apply is the replication apply option: it makes the artifact at path what the home holds, digest with rec, as a
// replica's puller does. It bypasses the repository's overwrite rules (the home applied them when it accepted the
// change), but not legal holds (see ApplyOptions) or releases, which refuse it with ErrHeld or ErrInRelease. The
// content is u, committed with the artifact, or with u nil the stored blob digest. Hooks see the change as they see an
// upload. It reports whether anything changed.
func (s *Store) Apply(ctx context.Context, repoID int64, path, digest string, u *blob.Upload, rec Replicated,
	opts ApplyOptions) (*Artifact, bool, error) {
	if u != nil {
		defer u.Discard(ctx)
	}
	var (
		out     *Artifact
		changed bool
		inner   *Store
	)
	err := db.Tx(ctx, s.q, func(tx pgx.Tx) error {
		out, changed = nil, false
		inner = s.InTx(tx)
		if opts.Check != nil {
			if err := opts.Check(ctx, tx); err != nil {
				return err
			}
		}
		var held, local bool
		var cur string
		// The row lock orders this with SetLocalHold: a hold placed at the replica either is seen here, or is placed
		// after this change commits.
		err := tx.QueryRow(ctx, `SELECT legal_hold, local_hold, blob_digest FROM artifacts
			WHERE repository_id = $1 AND path = $2 FOR UPDATE`, repoID, path).Scan(&held, &local, &cur)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if local {
			return fmt.Errorf("%w: %s", ErrLocalHold, path)
		}
		if held {
			if !opts.ReleaseHold {
				return fmt.Errorf("%w: %s", ErrHeld, path)
			}
			if _, err := tx.Exec(ctx, "UPDATE artifacts SET legal_hold = false WHERE repository_id = $1 AND path = $2",
				repoID, path); err != nil {
				return err
			}
		}
		put := PutOptions{ContentType: rec.ContentType, Overwrite: true, Metadata: rec.Metadata, Package: rec.Package,
			UploadedBy: rec.UploadedBy}
		var before *Artifact
		if cur != "" {
			if before, err = inner.Get(ctx, repoID, path); err != nil {
				return err
			}
		}
		var a *Artifact
		if u != nil {
			a, err = inner.insert(ctx, repoID, path, u.Digest, put, func(tx pgx.Tx) (int64, error) {
				return u.Size, s.blobs.Commit(ctx, tx, u)
			})
		} else {
			a, err = inner.Link(ctx, repoID, path, digest, put)
		}
		if err != nil {
			return err
		}
		changed = before == nil || before.Digest != a.Digest || !before.UpdatedAt.Equal(a.UpdatedAt)
		tag, err := tx.Exec(ctx, `UPDATE artifacts SET created_at = $3, updated_at = $4, legal_hold = $5
			WHERE repository_id = $1 AND path = $2
			  AND (created_at, updated_at, legal_hold) IS DISTINCT FROM ($3, $4, $5)`,
			repoID, path, rec.CreatedAt, rec.UpdatedAt, rec.LegalHold)
		if err != nil {
			return err
		}
		changed = changed || tag.RowsAffected() > 0 || held != rec.LegalHold
		props := rec.Properties
		if props == nil {
			props = map[string]string{}
		}
		pc, err := inner.SetProperties(ctx, repoID, path, props)
		if err != nil {
			return err
		}
		changed = changed || !pc.Empty()
		out, err = inner.Get(ctx, repoID, path)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if !s.inTx {
		inner.Committed()
	} else if s.afterCommit != nil && inner.afterCommit != nil {
		*s.afterCommit = append(*s.afterCommit, *inner.afterCommit...)
	}
	return out, changed, nil
}

// ApplyDelete deletes the artifact at path as the home did, for a replica's puller: into the repository's trash for
// trash (0 deletes it outright), so the deletion can be undone at the replica. Like Apply, it does not delete
// past a legal hold (see ApplyOptions) or a release. It reports whether there was an artifact to delete.
func (s *Store) ApplyDelete(ctx context.Context, repoID int64, path string, trash time.Duration, actor string,
	opts ApplyOptions) (bool, error) {
	var deleted bool
	err := db.Tx(ctx, s.q, func(tx pgx.Tx) error {
		deleted = false
		if opts.Check != nil {
			if err := opts.Check(ctx, tx); err != nil {
				return err
			}
		}
		var (
			held, local bool
			refs        int
		)
		err := tx.QueryRow(ctx, `SELECT legal_hold, local_hold, release_refs FROM artifacts
			WHERE repository_id = $1 AND path = $2 FOR UPDATE`, repoID, path).Scan(&held, &local, &refs)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case local:
			return fmt.Errorf("%w: %s", ErrLocalHold, path)
		case held && !opts.ReleaseHold:
			return fmt.Errorf("%w: %s", ErrHeld, path)
		case refs > 0:
			return fmt.Errorf("%w: %s", ErrInRelease, path)
		}
		if _, err := tx.Exec(ctx, `WITH d AS (
				DELETE FROM artifacts WHERE repository_id = $1 AND path = $2 RETURNING *
			)
			INSERT INTO trash (repository_id, path, blob_digest, size, content_type, metadata, purl, licenses,
				published_at, created_at, updated_at, last_downloaded_at, download_count, uploaded_by, expires_at,
				deleted_by, rule)
			SELECT repository_id, path, blob_digest, size, content_type, metadata, purl, licenses, published_at,
				created_at, updated_at, last_downloaded_at, download_count, uploaded_by,
				now() + make_interval(secs => $3), $4, 'replication'
			FROM d WHERE $3 > 0`, repoID, path, trash.Seconds(), actor); err != nil {
			return err
		}
		deleted = true
		if s.hook != nil {
			return s.hook.InTx(ctx, tx, Change{RepositoryID: repoID, Path: path, Deleted: true})
		}
		return nil
	})
	if err == nil && deleted && s.hook != nil && !s.inTx {
		s.hook.Committed()
	}
	return deleted, err
}
