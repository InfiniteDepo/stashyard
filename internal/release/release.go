// SPDX-License-Identifier: Apache-2.0

// Package release manages virtual repository releases (requirements §3.1): a named, immutable set of artifacts
// served through a virtual repository, such as everything one version of a product ships, each pinned to the
// member repository holding it and to its content digest. While a release exists, the artifacts it references are
// protected: cleanup keeps them, and they cannot be deleted or overwritten. Deleting the release lifts the
// protection.
package release

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// A release keeps the blobs it pinned: garbage collection never deletes one a release refers to, even if the
// artifact row went some other way.
func init() {
	blob.ReferenceChecks = append(blob.ReferenceChecks,
		"EXISTS (SELECT 1 FROM virtual_release_artifacts WHERE blob_digest = $1)")
}

// MaxArtifacts caps the artifacts in one release.
const MaxArtifacts = 10_000

// ErrNotFound is returned for a release that does not exist.
var ErrNotFound = fmt.Errorf("%w: release", httpx.ErrNotFound)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$`)

// ValidName reports whether name is a valid release name: 1-128 letters, digits and . _ + -, not starting with
// a dot, plus or dash.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Release is a named set of artifacts of a virtual repository.
type Release struct {
	ID          int64     `json:"-"`
	Repository  string    `json:"repository"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedBy   string    `json:"createdBy"`
	CreatedAt   time.Time `json:"createdAt"`
	// Count is the number of artifacts.
	Count int `json:"count"`
	// Artifacts lists them; it is left out of release lists.
	Artifacts []Item `json:"artifacts,omitempty"`
}

// Item is an artifact of a release: where it is stored and the content it was pinned to.
type Item struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	Size       int64  `json:"size"`
}

// Pin names an artifact to add to a release: its path in a member repository.
type Pin struct {
	RepositoryID int64
	Repository   string
	Path         string
}

// Store keeps releases in Postgres.
type Store struct {
	pool *pgxpool.Pool
	// created runs in the transaction that creates a release (webhooks).
	created func(ctx context.Context, tx pgx.Tx, virtID int64, rel *Release) error
}

// OnCreated sets f to run in the transaction that creates a release, after its artifacts are pinned, so what it
// writes commits or rolls back with the release (the webhook outbox). Call it before serving.
func (s *Store) OnCreated(f func(ctx context.Context, tx pgx.Tx, virtID int64, rel *Release) error) {
	s.created = f
}

// NewStore returns a Store.
func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Create records a release of the virtual repository virtID (named virtName) holding pins, pinning each artifact
// to its current content and protecting it. It fails with httpx.ErrConflict if the name is taken and
// artifact.ErrNotFound if an artifact does not exist.
func (s *Store) Create(ctx context.Context, virtID int64, virtName, name, description, by string, pins []Pin) (*Release, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("%w: invalid release name %q", httpx.ErrBadRequest, name)
	}
	if len(pins) == 0 || len(pins) > MaxArtifacts {
		return nil, fmt.Errorf("%w: a release holds 1-%d artifacts", httpx.ErrBadRequest, MaxArtifacts)
	}
	rel := &Release{Repository: virtName, Name: name, Description: description, CreatedBy: by, Artifacts: []Item{}}
	// Rows are locked in one order, by repository and path, everywhere they are locked several at a time (here, in
	// Delete and in cleanup's delete batches), so concurrent creates and deletes wait for each other instead of
	// deadlocking.
	pins = slices.Clone(pins)
	slices.SortFunc(pins, func(a, b Pin) int {
		return cmp.Or(cmp.Compare(a.RepositoryID, b.RepositoryID), strings.Compare(a.Path, b.Path))
	})
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Share-lock the repositories involved, as a legal hold does: a concurrent repository delete, which
		// checks for releases under an exclusive lock, either sees this release or runs first.
		locked := map[int64]bool{}
		lock := func(id int64) error {
			if locked[id] {
				return nil
			}
			locked[id] = true
			var one int
			err := tx.QueryRow(ctx, "SELECT 1 FROM repositories WHERE id = $1 FOR SHARE", id).Scan(&one)
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: repository", httpx.ErrNotFound)
			}
			return err
		}
		if err := lock(virtID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO virtual_releases (repository_id, name, description, created_by)
			VALUES ($1, $2, $3, $4) RETURNING id, created_at`, virtID, name, description, by).Scan(&rel.ID, &rel.CreatedAt)
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: release %s of %s already exists", httpx.ErrConflict, name, virtName)
		}
		if err != nil {
			return err
		}
		seen := map[Pin]bool{}
		for _, p := range pins {
			if seen[p] {
				continue
			}
			seen[p] = true
			if err := lock(p.RepositoryID); err != nil {
				return err
			}
			// Updating the row takes its lock: a delete or overwrite running now waits and then sees the reference.
			it := Item{Repository: p.Repository, Path: p.Path}
			err := tx.QueryRow(ctx, `UPDATE artifacts SET release_refs = release_refs + 1
				WHERE repository_id = $1 AND path = $2 RETURNING blob_digest, size`, p.RepositoryID, p.Path).
				Scan(&it.Digest, &it.Size)
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: %s/%s", artifact.ErrNotFound, p.Repository, p.Path)
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO virtual_release_artifacts (release_id, repository_id, path, blob_digest, size)
				VALUES ($1, $2, $3, $4, $5)`, rel.ID, p.RepositoryID, p.Path, it.Digest, it.Size); err != nil {
				return err
			}
			rel.Artifacts = append(rel.Artifacts, it)
		}
		if s.created != nil {
			rel.Count = len(rel.Artifacts)
			return s.created(ctx, tx, virtID, rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	rel.Count = len(rel.Artifacts)
	return rel, nil
}

// List returns the releases of a virtual repository, newest first, without their artifacts.
func (s *Store) List(ctx context.Context, virtID int64, virtName string) ([]*Release, error) {
	rows, err := s.pool.Query(ctx, `SELECT r.id, r.name, r.description, r.created_by, r.created_at,
			(SELECT count(*) FROM virtual_release_artifacts i WHERE i.release_id = r.id)
		FROM virtual_releases r WHERE r.repository_id = $1 ORDER BY r.created_at DESC, r.id DESC`, virtID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Release, error) {
		r := &Release{Repository: virtName}
		err := row.Scan(&r.ID, &r.Name, &r.Description, &r.CreatedBy, &r.CreatedAt, &r.Count)
		return r, err
	})
}

// Get returns a release with its artifacts, in path order.
func (s *Store) Get(ctx context.Context, virtID int64, virtName, name string) (*Release, error) {
	r := &Release{Repository: virtName, Name: name}
	err := s.pool.QueryRow(ctx, `SELECT id, description, created_by, created_at FROM virtual_releases
		WHERE repository_id = $1 AND name = $2`, virtID, name).Scan(&r.ID, &r.Description, &r.CreatedBy, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w %s of %s", ErrNotFound, name, virtName)
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT p.name, i.path, i.blob_digest, i.size FROM virtual_release_artifacts i
		JOIN repositories p ON p.id = i.repository_id WHERE i.release_id = $1 ORDER BY p.name, i.path`, r.ID)
	if err != nil {
		return nil, err
	}
	r.Artifacts, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Item, error) {
		var it Item
		err := row.Scan(&it.Repository, &it.Path, &it.Digest, &it.Size)
		return it, err
	})
	if err != nil {
		return nil, err
	}
	r.Count = len(r.Artifacts)
	return r, nil
}

// Delete removes a release and lifts its protection of the artifacts it referenced.
func (s *Store) Delete(ctx context.Context, virtID int64, virtName, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, "SELECT id FROM virtual_releases WHERE repository_id = $1 AND name = $2 FOR UPDATE",
			virtID, name).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w %s of %s", ErrNotFound, name, virtName)
		}
		if err != nil {
			return err
		}
		// Lock the referenced rows in the order Create does.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM artifacts a JOIN virtual_release_artifacts i
			ON a.repository_id = i.repository_id AND a.path = i.path
			WHERE i.release_id = $1 ORDER BY a.repository_id, a.path FOR UPDATE OF a`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE artifacts a SET release_refs = a.release_refs - 1
			FROM virtual_release_artifacts i
			WHERE i.release_id = $1 AND a.repository_id = i.repository_id AND a.path = i.path`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM virtual_releases WHERE id = $1", id)
		return err
	})
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}
