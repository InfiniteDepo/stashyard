// SPDX-License-Identifier: Apache-2.0

// Package builds records build info and promotes builds (ADR 0017). A CI job records a build: its name and number,
// where it came from (VCS revision and URL, CI run URL), when it ran, free-form properties, the artifacts it
// produced (each pinned to the repository holding it and to its content digest, and protected like a virtual
// repository release's) and the dependencies it consumed (a record only). Once closed, a build no longer changes,
// except that moving it updates where its artifacts are. Promotion copies or moves a closed build's artifacts to
// a target repository and records a status, such as staged or released.
package builds

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// A build keeps the blobs it pinned: garbage collection never deletes one a build refers to, even if the artifact
// row went some other way.
func init() {
	blob.ReferenceChecks = append(blob.ReferenceChecks,
		"EXISTS (SELECT 1 FROM build_artifacts WHERE blob_digest = $1)")
}

// Limits.
const (
	MaxArtifacts    = 10_000
	MaxDependencies = 10_000
	MaxProperties   = 256
	maxText         = 2048
	maxValue        = 4096
)

// Promotion modes.
const (
	Copy = "copy"
	Move = "move"
)

// Errors.
var (
	ErrNotFound = fmt.Errorf("%w: build", httpx.ErrNotFound)
	// ErrClosed is returned for a change to a closed build.
	ErrClosed = fmt.Errorf("%w: the build is closed", httpx.ErrConflict)
	// ErrChecksum means an artifact no longer holds the content the build recorded (or the caller expected).
	ErrChecksum = fmt.Errorf("%w: checksum mismatch", httpx.ErrConflict)
)

var (
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidName reports whether s is a valid build name, build number or promotion status: 1-128 letters, digits and
// . _ + -, not starting with a dot, plus or dash.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ValidDigest reports whether d is a sha256 digest as artifacts carry them: sha256:<64 lowercase hex>.
func ValidDigest(d string) bool { return digestRE.MatchString(d) }

// Build is the record of one CI build.
type Build struct {
	ID          int64             `json:"-"`
	Name        string            `json:"name"`
	Number      string            `json:"number"`
	VCSRevision string            `json:"vcsRevision,omitempty"`
	VCSURL      string            `json:"vcsUrl,omitempty"`
	CIURL       string            `json:"ciUrl,omitempty"`
	StartedAt   *time.Time        `json:"startedAt,omitempty"`
	FinishedAt  *time.Time        `json:"finishedAt,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
	CreatedBy   string            `json:"createdBy"`
	CreatedAt   time.Time         `json:"createdAt"`
	Closed      bool              `json:"closed"`
	ClosedAt    *time.Time        `json:"closedAt,omitempty"`
	// Statuses maps each promotion target to the status of the latest promotion there. A status says where a build
	// was promoted, by someone who may deploy there; it is not a status of the build as a whole.
	Statuses map[string]string `json:"statuses,omitempty"`
	// Count is the number of artifacts.
	Count int `json:"count"`
	// Repositories are the repositories holding the artifacts, for permission checks.
	Repositories []string `json:"repositories"`
	// Artifacts, Dependencies and Promotions are left out of build lists.
	Artifacts    []Item       `json:"artifacts,omitempty"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
	Promotions   []Promotion  `json:"promotions,omitempty"`
}

// Item is an artifact a build produced: where it is stored and the content it was pinned to.
type Item struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	Size       int64  `json:"size"`
}

// Dependency is an artifact a build consumed, as reported. Repository is empty for one from outside Stashyard.
type Dependency struct {
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
}

// Promotion records one promotion of a build.
type Promotion struct {
	Target     string    `json:"target"`
	Status     string    `json:"status"`
	Mode       string    `json:"mode"`
	Comment    string    `json:"comment,omitempty"`
	PromotedBy string    `json:"promotedBy"`
	PromotedAt time.Time `json:"promotedAt"`
}

// Pin names an artifact a build produced: its path in a repository and, if set, the digest it must hold.
type Pin struct {
	RepositoryID int64
	Repository   string
	Path         string
	Digest       string
}

// Store keeps builds in Postgres.
type Store struct {
	pool *pgxpool.Pool
	arts *artifact.Store
}

// NewStore returns a Store. arts writes the artifacts a promotion copies or moves.
func NewStore(pool *pgxpool.Pool, arts *artifact.Store) *Store { return &Store{pool: pool, arts: arts} }

// Validate checks a build's name, number and descriptive fields.
func (b *Build) Validate() error {
	switch {
	case !ValidName(b.Name):
		return fmt.Errorf("%w: invalid build name %q", httpx.ErrBadRequest, b.Name)
	case !ValidName(b.Number):
		return fmt.Errorf("%w: invalid build number %q", httpx.ErrBadRequest, b.Number)
	case len(b.VCSRevision) > 256 || len(b.VCSURL) > maxText || len(b.CIURL) > maxText:
		return fmt.Errorf("%w: vcsRevision, vcsUrl or ciUrl is too long", httpx.ErrBadRequest)
	case len(b.Properties) > MaxProperties:
		return fmt.Errorf("%w: at most %d properties", httpx.ErrBadRequest, MaxProperties)
	}
	for field, v := range map[string]string{"vcsRevision": b.VCSRevision, "vcsUrl": b.VCSURL, "ciUrl": b.CIURL} {
		if err := plainText(field, v); err != nil {
			return err
		}
	}
	for field, v := range map[string]string{"vcsUrl": b.VCSURL, "ciUrl": b.CIURL} {
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("%w: %s must be an http or https URL", httpx.ErrBadRequest, field)
		}
	}
	for k, v := range b.Properties {
		if k == "" || len(k) > 256 || len(v) > maxValue {
			return fmt.Errorf("%w: property names are 1-256 bytes and values at most %d", httpx.ErrBadRequest, maxValue)
		}
		if err := plainText("property "+k, k+v); err != nil {
			return err
		}
	}
	return nil
}

// plainText refuses control characters other than newlines and tabs (NUL above all, which PostgreSQL text and
// jsonb cannot store) and invalid UTF-8 in a field. Newlines and tabs are kept: a property may hold a commit message.
func control(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' }

func plainText(field, v string) error {
	if !utf8.ValidString(v) || strings.ContainsFunc(v, control) {
		return fmt.Errorf("%w: %s contains a control character or invalid UTF-8", httpx.ErrBadRequest, field)
	}
	return nil
}

func validDependencies(deps []Dependency) error {
	if len(deps) > MaxDependencies {
		return fmt.Errorf("%w: a build holds at most %d dependencies", httpx.ErrBadRequest, MaxDependencies)
	}
	for _, d := range deps {
		if d.Path == "" || len(d.Path) > 1024 || len(d.Repository) > 256 {
			return fmt.Errorf("%w: a dependency needs a path of 1-1024 bytes", httpx.ErrBadRequest)
		}
		if err := plainText("dependency", d.Repository+d.Path); err != nil {
			return err
		}
		if !ValidDigest(d.Digest) {
			return fmt.Errorf("%w: dependency %s: digest must be sha256:<64 hex digits>", httpx.ErrBadRequest, d.Path)
		}
	}
	return nil
}

// ErrExists is returned (wrapping httpx.ErrConflict) when a build to record exists.
var ErrExists = fmt.Errorf("%w: the build exists", httpx.ErrConflict)

// Create records a build, pinning and protecting the artifacts in pins and recording deps; closed closes it at
// once. It fails with ErrExists if the build exists, artifact.ErrNotFound if an artifact does not, and ErrChecksum
// if an artifact does not hold the digest its pin names. An existing build is never replaced.
func (s *Store) Create(ctx context.Context, b *Build, by string, pins []Pin, deps []Dependency, closed bool) (*Build, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if err := validDependencies(deps); err != nil {
		return nil, err
	}
	props := b.Properties
	if props == nil {
		props = map[string]string{}
	}
	pj, err := json.Marshal(props)
	if err != nil {
		return nil, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `INSERT INTO builds (name, number, vcs_revision, vcs_url, ci_url, started_at,
				finished_at, properties, created_by, closed_at)
			VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $10 THEN coalesce($7, now()) ELSE $7 END, $8, $9,
				CASE WHEN $10 THEN now() END)
			RETURNING id`, b.Name, b.Number, b.VCSRevision, b.VCSURL, b.CIURL, b.StartedAt, b.FinishedAt, pj, by,
			closed).Scan(&id)
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: build %s #%s", ErrExists, b.Name, b.Number)
		}
		if err != nil {
			return err
		}
		return add(ctx, tx, id, pins, deps)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, b.Name, b.Number)
}

// Add pins more artifacts to an open build and records more dependencies. Artifacts and dependencies it already
// has are kept as they are.
func (s *Store) Add(ctx context.Context, name, number string, pins []Pin, deps []Dependency) (*Build, error) {
	if err := validDependencies(deps); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		id, closed, err := lockBuild(ctx, tx, name, number)
		if err != nil {
			return err
		}
		if closed {
			return fmt.Errorf("%w: %s #%s", ErrClosed, name, number)
		}
		return add(ctx, tx, id, pins, deps)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, name, number)
}

// lockBuild locks a build's row, so changes to one build (adding, closing, promoting, deleting) run one at a time.
func lockBuild(ctx context.Context, tx pgx.Tx, name, number string) (id int64, closed bool, err error) {
	err = tx.QueryRow(ctx, "SELECT id, closed_at IS NOT NULL FROM builds WHERE name = $1 AND number = $2 FOR UPDATE",
		name, number).Scan(&id, &closed)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, NotFound(name, number)
	}
	return id, closed, err
}

// add pins pins to build id and records deps, in tx.
func add(ctx context.Context, tx pgx.Tx, id int64, pins []Pin, deps []Dependency) error {
	// Rows are locked in one order, by repository and path, everywhere several are locked at once (releases,
	// builds, promotions, cleanup's delete batches), so concurrent calls wait for each other instead of deadlocking.
	pins = slices.Clone(pins)
	slices.SortFunc(pins, func(a, b Pin) int {
		return cmp.Or(cmp.Compare(a.RepositoryID, b.RepositoryID), strings.Compare(a.Path, b.Path))
	})
	locked := map[int64]bool{}
	for i, p := range pins {
		if i > 0 && pins[i-1].RepositoryID == p.RepositoryID && pins[i-1].Path == p.Path {
			if pins[i-1].Digest != "" && p.Digest != "" && pins[i-1].Digest != p.Digest {
				return fmt.Errorf("%w: %s/%s is listed with two digests", httpx.ErrBadRequest, p.Repository, p.Path)
			}
			continue
		}
		if p.Digest != "" && !ValidDigest(p.Digest) {
			return fmt.Errorf("%w: %s/%s: digest must be sha256:<64 hex digits>", httpx.ErrBadRequest, p.Repository, p.Path)
		}
		// Share-lock the repository, as a release does: a concurrent repository delete, which checks for builds
		// under an exclusive lock, either sees this build or runs first.
		if !locked[p.RepositoryID] {
			locked[p.RepositoryID] = true
			var one int
			err := tx.QueryRow(ctx, "SELECT 1 FROM repositories WHERE id = $1 FOR SHARE", p.RepositoryID).Scan(&one)
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: repository %s", httpx.ErrNotFound, p.Repository)
			}
			if err != nil {
				return err
			}
		}
		var digest string
		var size int64
		err := tx.QueryRow(ctx, `SELECT blob_digest, size FROM artifacts WHERE repository_id = $1 AND path = $2
			FOR UPDATE`, p.RepositoryID, p.Path).Scan(&digest, &size)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s/%s", artifact.ErrNotFound, p.Repository, p.Path)
		}
		if err != nil {
			return err
		}
		if p.Digest != "" && p.Digest != digest {
			return fmt.Errorf("%w: %s/%s holds %s, not %s", ErrChecksum, p.Repository, p.Path, digest, p.Digest)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO build_artifacts (build_id, repository_id, path, blob_digest, size)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, id, p.RepositoryID, p.Path, digest, size)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue // already in the build, and pinned since
		}
		// The row is locked: a delete or overwrite running now waits and then sees the reference.
		if _, err := tx.Exec(ctx, `UPDATE artifacts SET release_refs = release_refs + 1
			WHERE repository_id = $1 AND path = $2`, p.RepositoryID, p.Path); err != nil {
			return err
		}
	}
	if len(deps) > 0 {
		repos, paths, digests := make([]string, len(deps)), make([]string, len(deps)), make([]string, len(deps))
		for i, d := range deps {
			repos[i], paths[i], digests[i] = d.Repository, d.Path, d.Digest
		}
		// Count what the build would hold before writing anything.
		var n int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM build_dependencies WHERE build_id = $1) +
			(SELECT count(*) FROM (SELECT DISTINCT r, p FROM unnest($2::text[], $3::text[]) AS u(r, p)
				WHERE NOT EXISTS (SELECT 1 FROM build_dependencies d WHERE d.build_id = $1 AND d.repository = u.r
					AND d.path = u.p)) n)`, id, repos, paths).Scan(&n); err != nil {
			return err
		}
		if n > MaxDependencies {
			return fmt.Errorf("%w: a build holds at most %d dependencies", httpx.ErrBadRequest, MaxDependencies)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO build_dependencies (build_id, repository, path, digest)
			SELECT $1, r, p, d FROM unnest($2::text[], $3::text[], $4::text[]) AS u(r, p, d)
			ON CONFLICT DO NOTHING`, id, repos, paths, digests); err != nil {
			return err
		}
	}
	var nArts int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM build_artifacts WHERE build_id = $1`, id).Scan(&nArts); err != nil {
		return err
	}
	if nArts > MaxArtifacts {
		return fmt.Errorf("%w: a build holds at most %d artifacts and %d dependencies", httpx.ErrBadRequest,
			MaxArtifacts, MaxDependencies)
	}
	return nil
}

// Close closes a build: its record no longer changes. finishedAt, if set, is when it finished (default: now, unless
// recorded before). Closing a closed build changes nothing.
func (s *Store) Close(ctx context.Context, name, number string, finishedAt *time.Time) (*Build, error) {
	if _, err := s.pool.Exec(ctx, `UPDATE builds SET finished_at = coalesce(finished_at, $3, now()),
		closed_at = now() WHERE name = $1 AND number = $2 AND closed_at IS NULL`, name, number, finishedAt); err != nil {
		return nil, err
	}
	return s.Get(ctx, name, number)
}

const buildColumns = `b.id, b.name, b.number, b.vcs_revision, b.vcs_url, b.ci_url, b.started_at, b.finished_at,
	b.properties, b.created_by, b.created_at, b.closed_at,
	coalesce((SELECT jsonb_object_agg(s.target, s.status) FROM (SELECT DISTINCT ON (p.target) p.target, p.status
		FROM build_promotions p WHERE p.build_id = b.id ORDER BY p.target, p.promoted_at DESC, p.id DESC) s), '{}'),
	(SELECT count(*) FROM build_artifacts i WHERE i.build_id = b.id),
	array(SELECT DISTINCT r.name FROM build_artifacts i JOIN repositories r ON r.id = i.repository_id
		WHERE i.build_id = b.id ORDER BY r.name)`

func scanBuild(row pgx.Row) (*Build, error) {
	var b Build
	err := row.Scan(&b.ID, &b.Name, &b.Number, &b.VCSRevision, &b.VCSURL, &b.CIURL, &b.StartedAt, &b.FinishedAt,
		&b.Properties, &b.CreatedBy, &b.CreatedAt, &b.ClosedAt, &b.Statuses, &b.Count, &b.Repositories)
	if err != nil {
		return nil, err
	}
	b.Closed = b.ClosedAt != nil
	if len(b.Properties) == 0 {
		b.Properties = nil
	}
	if len(b.Statuses) == 0 {
		b.Statuses = nil
	}
	return &b, nil
}

// NotFound is the error for a build that does not exist, which a build hidden from the caller answers too.
func NotFound(name, number string) error { return fmt.Errorf("%w %s #%s", ErrNotFound, name, number) }

// Get returns a build with its artifacts (in repository and path order), dependencies and promotions (oldest
// first), all read from one snapshot.
func (s *Store) Get(ctx context.Context, name, number string) (*Build, error) {
	if !ValidName(name) || !ValidName(number) {
		return nil, NotFound(name, number)
	}
	var b *Build
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			var err error
			b, err = scanBuild(tx.QueryRow(ctx, "SELECT "+buildColumns+" FROM builds b WHERE b.name = $1 AND b.number = $2",
				name, number))
			if errors.Is(err, pgx.ErrNoRows) {
				return NotFound(name, number)
			}
			if err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT r.name, i.path, i.blob_digest, i.size FROM build_artifacts i
				JOIN repositories r ON r.id = i.repository_id WHERE i.build_id = $1 ORDER BY r.name, i.path`, b.ID)
			if err != nil {
				return err
			}
			if b.Artifacts, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Item]); err != nil {
				return err
			}
			rows, err = tx.Query(ctx, `SELECT repository, path, digest FROM build_dependencies WHERE build_id = $1
				ORDER BY repository, path`, b.ID)
			if err != nil {
				return err
			}
			if b.Dependencies, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Dependency]); err != nil {
				return err
			}
			rows, err = tx.Query(ctx, `SELECT target, status, mode, comment, promoted_by, promoted_at FROM build_promotions
				WHERE build_id = $1 ORDER BY promoted_at, id`, b.ID)
			if err != nil {
				return err
			}
			b.Promotions, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Promotion])
			return err
		})
	if err != nil {
		return nil, err
	}
	return b, nil
}

// ArtifactsIn returns up to limit artifacts of the build with the given id that are stored in the repositories
// named in repos, by repository name and path, after the one in after (all if after is zero): for permission
// checks on a listing, a chunk at a time.
func (s *Store) ArtifactsIn(ctx context.Context, id int64, repos []string, after Item, limit int) ([]Item, error) {
	rows, err := s.pool.Query(ctx, `SELECT r.name, i.path, i.blob_digest, i.size FROM build_artifacts i
		JOIN repositories r ON r.id = i.repository_id
		WHERE i.build_id = $1 AND r.name = ANY($2) AND (r.name, i.path) > ($3, $4)
		ORDER BY r.name, i.path LIMIT $5`, id, repos, after.Repository, after.Path, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Item])
}

// List returns builds without their artifacts, newest first: those named name if it is set, with an id below
// before if it is not zero, at most limit.
func (s *Store) List(ctx context.Context, name string, before int64, limit int) ([]*Build, error) {
	if name != "" && !ValidName(name) {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, "SELECT "+buildColumns+` FROM builds b WHERE ($1 = '' OR b.name = $1)
		AND ($2 = 0 OR b.id < $2) ORDER BY b.id DESC LIMIT $3`, name, before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Build, error) { return scanBuild(row) })
}

// Delete removes a build and lifts its protection of the artifacts it pinned. expect is the build's artifacts as
// the caller authorized the deletion; if the build holds others when it is locked, Delete fails with
// httpx.ErrConflict.
func (s *Store) Delete(ctx context.Context, name, number string, expect []Pin) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		id, _, err := lockBuild(ctx, tx, name, number)
		if err != nil {
			return err
		}
		items, err := lockedItems(ctx, tx, id)
		if err != nil {
			return err
		}
		if !sameItems(items, expect) {
			return fmt.Errorf("%w: build %s #%s changed while its deletion was authorized; try again", httpx.ErrConflict,
				name, number)
		}
		return deleteBuild(ctx, tx, id)
	})
}

// DeleteUnchanged deletes want, a build as listed, if it is unchanged: still open or closed as it was, with the
// same promotion statuses, properties and artifacts (expect). also runs in the same transaction after the delete,
// to record it. deleted is false if the build changed or is gone.
func (s *Store) DeleteUnchanged(ctx context.Context, want *Build, expect []Pin, also func(pgx.Tx) error) (deleted bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var one int
		err := tx.QueryRow(ctx, "SELECT 1 FROM builds WHERE id = $1 FOR UPDATE", want.ID).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// Read the locked build afresh.
		cur, err := scanBuild(tx.QueryRow(ctx, "SELECT "+buildColumns+" FROM builds b WHERE b.id = $1", want.ID))
		if err != nil {
			return err
		}
		items, err := lockedItems(ctx, tx, want.ID)
		if err != nil {
			return err
		}
		if cur.Closed != want.Closed || !maps.Equal(cur.Statuses, want.Statuses) ||
			!maps.Equal(cur.Properties, want.Properties) || !sameItems(items, expect) {
			return nil
		}
		if err := deleteBuild(ctx, tx, want.ID); err != nil {
			return err
		}
		deleted = true
		if also != nil {
			return also(tx)
		}
		return nil
	})
	return deleted && err == nil, err
}

// lockedItems returns the artifacts of build id, whose row tx has locked, by repository and path.
func lockedItems(ctx context.Context, tx pgx.Tx, id int64) ([]item, error) {
	rows, err := tx.Query(ctx, `SELECT repository_id, path, blob_digest FROM build_artifacts WHERE build_id = $1
		ORDER BY repository_id, path`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (item, error) {
		var it item
		err := r.Scan(&it.repoID, &it.path, &it.digest)
		return it, err
	})
}

// deleteBuild deletes build id, whose row tx has locked, unpinning its artifacts.
func deleteBuild(ctx context.Context, tx pgx.Tx, id int64) error {
	// Lock the referenced rows in the order everyone does.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM artifacts a JOIN build_artifacts i
		ON a.repository_id = i.repository_id AND a.path = i.path
		WHERE i.build_id = $1 ORDER BY a.repository_id, a.path FOR UPDATE OF a`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE artifacts a SET release_refs = a.release_refs - 1
		FROM build_artifacts i
		WHERE i.build_id = $1 AND a.repository_id = i.repository_id AND a.path = i.path`, id); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "DELETE FROM builds WHERE id = $1", id)
	return err
}

// Target is the repository a promotion copies or moves to.
type Target struct {
	ID   int64
	Name string
}

// PromoteResult reports a promotion.
type PromoteResult struct {
	Promotion Promotion `json:"promotion"`
	// Created is false when the build had been promoted the same way before: then nothing is recorded again.
	Created bool `json:"created"`
	// Copied and Moved count the artifacts this call stored in the target; Unchanged those already there.
	Copied    int `json:"copied"`
	Moved     int `json:"moved"`
	Unchanged int `json:"unchanged"`
}

type item struct {
	repoID int64
	path   string
	digest string
}

type key struct {
	repoID int64
	path   string
}

type row struct {
	digest string
	refs   int
	held   bool
}

// Promote copies or moves the artifacts of a closed build to target, keeping their paths, and records the
// promotion with status. Before anything is written, each artifact must still hold the content the build recorded
// (ErrChecksum otherwise), and a target path that exists must hold the same content (httpx.ErrConflict otherwise):
// either everything is promoted or nothing is. Promoting again the same way changes nothing and records nothing
// new; a path already in the target with the same content counts as unchanged. A move deletes the source
// artifacts and moves the build's pins to the copies; it refuses an artifact under legal hold or referenced by a
// release or another build.
//
// expect is the build's artifacts as the caller authorized them; if the build holds other artifacts when it is
// locked (a concurrent move changed them), Promote refuses with httpx.ErrConflict.
func (s *Store) Promote(ctx context.Context, name, number string, expect []Pin, target Target, status, mode, comment, by string) (*PromoteResult, error) {
	if !ValidName(status) {
		return nil, fmt.Errorf("%w: invalid status %q", httpx.ErrBadRequest, status)
	}
	if mode != Copy && mode != Move {
		return nil, fmt.Errorf("%w: mode must be copy or move", httpx.ErrBadRequest)
	}
	if len(comment) > maxText {
		return nil, fmt.Errorf("%w: the comment is too long", httpx.ErrBadRequest)
	}
	if err := plainText("comment", comment); err != nil {
		return nil, err
	}
	res := &PromoteResult{}
	var arts *artifact.Store
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock order: the build, then the blobs, then the repositories, then the artifact rows by repository and
		// path. Uploads lock a blob before the artifact row, so blobs come first here too. The blob lock is the one
		// an upload takes (NO KEY UPDATE): it does not block the key-share locks of rows referencing the blob, such as
		// the trash entries a cleanup run holding artifact rows inserts.
		id, closed, err := lockBuild(ctx, tx, name, number)
		if err != nil {
			return err
		}
		if !closed {
			return fmt.Errorf("%w: close build %s #%s before promoting it", httpx.ErrConflict, name, number)
		}
		items, err := lockedItems(ctx, tx, id)
		if err != nil {
			return err
		}
		if !sameItems(items, expect) {
			return fmt.Errorf("%w: build %s #%s changed while the promotion was authorized; try again", httpx.ErrConflict,
				name, number)
		}
		digests := make([]string, 0, len(items))
		repoIDs := []int64{target.ID}
		keyRepos, keyPaths := []int64{}, []string{}
		for _, it := range items {
			digests = append(digests, it.digest)
			repoIDs = append(repoIDs, it.repoID)
			keyRepos, keyPaths = append(keyRepos, it.repoID, target.ID), append(keyPaths, it.path, it.path)
		}
		if _, err := tx.Exec(ctx, "SELECT 1 FROM blobs WHERE digest = ANY($1) ORDER BY digest FOR NO KEY UPDATE", digests); err != nil {
			return err
		}
		repoRows, err := tx.Query(ctx, "SELECT id FROM repositories WHERE id = ANY($1) ORDER BY id FOR SHARE", repoIDs)
		if err != nil {
			return err
		}
		present, err := pgx.CollectRows(repoRows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		if !slices.Contains(present, target.ID) {
			return fmt.Errorf("%w: repository %s", httpx.ErrNotFound, target.Name)
		}
		lockRows, err := tx.Query(ctx, `SELECT repository_id, path, blob_digest, release_refs, legal_hold FROM artifacts
			WHERE (repository_id, path) IN (SELECT * FROM unnest($1::bigint[], $2::text[]))
			ORDER BY repository_id, path FOR UPDATE`, keyRepos, keyPaths)
		if err != nil {
			return err
		}
		current := map[key]row{}
		for lockRows.Next() {
			var k key
			var r row
			if err := lockRows.Scan(&k.repoID, &k.path, &r.digest, &r.refs, &r.held); err != nil {
				lockRows.Close()
				return err
			}
			current[k] = r
		}
		lockRows.Close()
		if err := lockRows.Err(); err != nil {
			return err
		}
		repoName := func(id int64) string {
			var n string
			_ = tx.QueryRow(ctx, "SELECT name FROM repositories WHERE id = $1", id).Scan(&n)
			return n
		}
		// Check everything first.
		paths := map[string]string{}
		for _, it := range items {
			if d, ok := paths[it.path]; ok && d != it.digest {
				return fmt.Errorf("%w: the build has two artifacts at %s with different content; the target can hold one",
					httpx.ErrConflict, it.path)
			}
			paths[it.path] = it.digest
			if it.repoID == target.ID {
				continue
			}
			src, ok := current[key{it.repoID, it.path}]
			if !ok || src.digest != it.digest {
				return fmt.Errorf("%w: %s/%s no longer holds the content build %s #%s recorded (%s)", ErrChecksum,
					repoName(it.repoID), it.path, name, number, it.digest)
			}
			if dst, ok := current[key{target.ID, it.path}]; ok && dst.digest != it.digest {
				return fmt.Errorf("%w: %s/%s already holds different content", httpx.ErrConflict, target.Name, it.path)
			}
			if mode == Move && (src.held || src.refs > 1) {
				return fmt.Errorf("%w: %s/%s is under legal hold or referenced by a release or another build; copy it instead",
					httpx.ErrConflict, repoName(it.repoID), it.path)
			}
		}
		arts = s.arts.InTx(tx)
		for _, it := range items {
			if it.repoID == target.ID {
				res.Unchanged++
				continue
			}
			_, inTarget := current[key{target.ID, it.path}]
			if !inTarget {
				src, err := arts.Get(ctx, it.repoID, it.path)
				if err != nil {
					return err
				}
				if _, err := arts.Link(ctx, target.ID, it.path, it.digest, artifact.PutOptions{
					ContentType: src.ContentType, Metadata: src.Metadata, UploadedBy: by,
					Package: &artifact.Package{PURL: src.PURL, Licenses: src.Licenses, PublishedAt: src.PublishedAt},
				}); errors.Is(err, artifact.ErrExists) {
					// Uploaded since the rows were locked (a path that did not exist cannot be locked).
					return fmt.Errorf("%w: %s/%s was uploaded meanwhile; promote again", httpx.ErrConflict, target.Name, it.path)
				} else if err != nil {
					return err
				}
				current[key{target.ID, it.path}] = row{digest: it.digest}
			}
			if mode == Copy {
				if inTarget {
					res.Unchanged++
				} else {
					res.Copied++
				}
				continue
			}
			if err := s.moveOne(ctx, tx, arts, id, it, target.ID); err != nil {
				return err
			}
			res.Moved++
		}
		res.Promotion = Promotion{Target: target.Name, Status: status, Mode: mode, Comment: comment, PromotedBy: by}
		err = tx.QueryRow(ctx, `INSERT INTO build_promotions (build_id, target, status, mode, comment, promoted_by)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING promoted_at`,
			id, target.Name, status, mode, comment, by).Scan(&res.Promotion.PromotedAt)
		if err == nil {
			res.Created = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return tx.QueryRow(ctx, `SELECT comment, promoted_by, promoted_at FROM build_promotions
			WHERE build_id = $1 AND target = $2 AND status = $3 AND mode = $4`, id, target.Name, status, mode).
			Scan(&res.Promotion.Comment, &res.Promotion.PromotedBy, &res.Promotion.PromotedAt)
	})
	if err != nil {
		return nil, err
	}
	if arts != nil {
		arts.Committed()
	}
	return res, nil
}

// sameItems reports whether the build's locked artifacts are the ones the caller expected.
func sameItems(items []item, expect []Pin) bool {
	if len(items) != len(expect) {
		return false
	}
	want := make(map[key]string, len(expect))
	for _, p := range expect {
		want[key{p.RepositoryID, p.Path}] = p.Digest
	}
	for _, it := range items {
		if d, ok := want[key{it.repoID, it.path}]; !ok || d != it.digest {
			return false
		}
	}
	return true
}

// moveOne moves the build's pin of it from its repository to the copy in target, then deletes the source.
func (s *Store) moveOne(ctx context.Context, tx pgx.Tx, arts *artifact.Store, id int64, it item, target int64) error {
	if _, err := tx.Exec(ctx, `UPDATE artifacts SET release_refs = release_refs - 1 WHERE repository_id = $1 AND path = $2`,
		it.repoID, it.path); err != nil {
		return err
	}
	if err := arts.Delete(ctx, it.repoID, it.path); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE build_artifacts SET repository_id = $4 WHERE build_id = $1 AND repository_id = $2
		AND path = $3 AND NOT EXISTS (SELECT 1 FROM build_artifacts WHERE build_id = $1 AND repository_id = $4 AND path = $3)`,
		id, it.repoID, it.path, target)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// The build already pins the same path in the target: drop the source pin.
		_, err := tx.Exec(ctx, "DELETE FROM build_artifacts WHERE build_id = $1 AND repository_id = $2 AND path = $3",
			id, it.repoID, it.path)
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE artifacts SET release_refs = release_refs + 1 WHERE repository_id = $1 AND path = $2`,
		target, it.path)
	return err
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}
