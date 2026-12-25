// SPDX-License-Identifier: Apache-2.0

// Package artifact stores artifacts: a path in a repository pointing at a blob.
package artifact

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/usage"
)

// Errors.
var (
	ErrNotFound    = errors.New("artifact not found")
	ErrExists      = errors.New("artifact already exists and the repository does not allow overwrites")
	ErrInvalidPath = errors.New("invalid artifact path")
	ErrHeld        = errors.New("artifact is under legal hold")
	// ErrInRelease means the artifact is referenced by a virtual repository release or a build, which pins its
	// content.
	ErrInRelease = errors.New("artifact is part of a virtual repository release or a build; delete those first")

	errUnchanged = errors.New("artifact unchanged")
)

// Artifact is one stored file.
type Artifact struct {
	ID               int64           `json:"-"`
	RepositoryID     int64           `json:"-"`
	Path             string          `json:"path"`
	Digest           string          `json:"digest"`
	Size             int64           `json:"size"`
	ContentType      string          `json:"contentType"`
	Metadata         json.RawMessage `json:"metadata,omitempty"`
	CreatedAt        time.Time       `json:"createdAt"`
	UpdatedAt        time.Time       `json:"updatedAt"`
	LastDownloadedAt *time.Time      `json:"lastDownloadedAt,omitempty"`
	DownloadCount    int64           `json:"downloadCount"`
	// PURL is the package URL of the artifact's package version, if the format knows it. The vulnerability gate
	// checks artifacts that have one.
	PURL string `json:"purl,omitempty"`
	// Licenses are SPDX identifiers of the package, if known.
	Licenses []string `json:"licenses,omitempty"`
	// PublishedAt is when the package version was published upstream, if known.
	PublishedAt *time.Time `json:"publishedAt,omitempty"`
	// LegalHold protects the artifact from deletion, overwrite and cleanup until released.
	LegalHold bool `json:"legalHold,omitempty"`
	// UploadedBy is the user who uploaded the artifact; empty for cached remote content.
	UploadedBy string `json:"uploadedBy,omitempty"`
	// Properties are the artifact's key/value labels. Only single-artifact reads fill them in.
	Properties map[string]string `json:"properties,omitempty"`
	// SHA1 and MD5 are the content's other digests, in hex, for clients that verify with them (ADR 0020). Only
	// single-artifact reads fill them in, and only once known: content stored before they were recorded gets them
	// from a background job.
	SHA1 string `json:"sha1,omitempty"`
	MD5  string `json:"md5,omitempty"`
}

// Package describes the package version an artifact holds.
type Package struct {
	PURL        string
	Licenses    []string
	PublishedAt *time.Time
}

// ValidatePath checks an artifact path: relative, slash-separated, no empty, "." or ".." segments, no control
// characters or backslashes, at most 1024 bytes.
func ValidatePath(p string) error {
	if p == "" || len(p) > 1024 {
		return fmt.Errorf("%w: length must be 1-1024", ErrInvalidPath)
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: %q has an empty, '.' or '..' segment", ErrInvalidPath, p)
		}
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return fmt.Errorf("%w: %q contains a control character or backslash", ErrInvalidPath, p)
		}
	}
	return nil
}

// Store reads and writes artifacts.
type Store struct {
	pool      *pgxpool.Pool
	q         db.Conn // pool, or the connection given to With
	blobs     *blob.Store
	log       *slog.Logger
	downloads *downloads // shared by the copies With makes
	hook      Hook
	updated   UpdateHook
	// inTx is set by InTx: the caller commits, so it calls Committed itself. afterCommit holds what Committed runs
	// then (soft-quota logs and warnings of the changes made).
	inTx        bool
	afterCommit *[]func()
}

// Change is a committed change of the artifact at a path: new content (Put, Link) or a deletion.
type Change struct {
	RepositoryID int64
	Path         string
	Deleted      bool
	// Digest, Size and ContentType describe the new content; empty for a deletion.
	Digest      string
	Size        int64
	ContentType string
	// Overwritten is set when new content replaced content already at the path.
	Overwritten bool
	// UploadedBy names who stored the new content, when known.
	UploadedBy string
}

// Hook sees every artifact change. InTx runs inside the transaction that commits it, so what it writes commits or
// rolls back with the change (the export outbox, ADR 0016). Committed runs after the commit.
type Hook interface {
	InTx(ctx context.Context, tx pgx.Tx, c Change) error
	Committed()
}

// SetHook sets the hook that sees every change. Call it before serving.
func (s *Store) SetHook(h Hook) { s.hook = h }

// UpdateHook sees changes of an artifact that keep its content: its legal hold, properties, metadata or package
// URL. It runs inside the transaction that commits the change; an error rolls the change back.
type UpdateHook func(ctx context.Context, tx pgx.Tx, repoID int64, path string) error

// SetUpdateHook sets the hook that sees every change of an artifact that keeps its content (the replication feed).
// Call it before serving.
func (s *Store) SetUpdateHook(h UpdateHook) { s.updated = h }

func (s *Store) updatedInTx(ctx context.Context, tx pgx.Tx, repoID int64, path string) error {
	if s.updated == nil {
		return nil
	}
	return s.updated(ctx, tx, repoID, path)
}

// Hooks is a Hook that runs several hooks in order: in the transaction, the first error rolls the change back.
type Hooks []Hook

// InTx implements Hook.
func (hs Hooks) InTx(ctx context.Context, tx pgx.Tx, c Change) error {
	for _, h := range hs {
		if err := h.InTx(ctx, tx, c); err != nil {
			return err
		}
	}
	return nil
}

// Committed implements Hook.
func (hs Hooks) Committed() {
	for _, h := range hs {
		h.Committed()
	}
}

// NewStore returns a Store.
func NewStore(pool *pgxpool.Pool, blobs *blob.Store, log *slog.Logger) *Store {
	return &Store{pool: pool, q: pool, blobs: blobs, log: log, downloads: &downloads{pending: map[int64]int64{}}}
}

// InTx returns a Store whose changes are part of the caller's transaction tx (each runs in a savepoint). Nothing
// is reported until the caller calls the returned Store's Committed after tx commits: neither the hook's Committed
// nor soft-quota logs and warnings. If tx rolls back, drop the Store.
func (s *Store) InTx(tx pgx.Tx) *Store {
	c := s.With(tx)
	c.inTx = true
	c.afterCommit = new([]func())
	return c
}

// Committed reports the changes made through a Store from InTx once they have committed: it tells the hook, and
// logs and warns of soft-quota crossings.
func (s *Store) Committed() {
	if s.hook != nil {
		s.hook.Committed()
	}
	if s.afterCommit != nil {
		for _, f := range *s.afterCommit {
			f()
		}
		*s.afterCommit = nil
	}
}

// With returns a Store that runs its queries on conn, e.g. a connection already holding an advisory lock, so the
// caller does not need a second pool connection while holding the first.
func (s *Store) With(conn db.Conn) *Store {
	c := *s
	c.q = conn
	return &c
}

// Blobs returns the blob store.
func (s *Store) Blobs() *blob.Store { return s.blobs }

// PutOptions configures Put.
type PutOptions struct {
	ContentType string
	Overwrite   bool
	Metadata    json.RawMessage
	// Package, if set, records the package coordinates for the vulnerability gate.
	Package *Package
	// UploadedBy is the uploading user, shown in the portal.
	UploadedBy string
	// Internal marks a file the server rewrites in place as part of a client's change it already accepted (an
	// index, refs, repodata). Rewriting it counts toward the repository's usage but is never refused by a hard
	// quota, so a refused rewrite cannot leave a package half stored. A new internal file is checked like any
	// upload, so internal files cannot add files or bytes past a limit without bound.
	Internal bool
}

// Put commits an ingested upload as the artifact at path, in one transaction: when Put returns, the artifact is
// visible on every node. The upload is discarded if the commit fails.
func (s *Store) Put(ctx context.Context, repoID int64, path string, u *blob.Upload, opts PutOptions) (*Artifact, error) {
	defer u.Discard(ctx)
	return s.insert(ctx, repoID, path, u.Digest, opts, func(tx pgx.Tx) (int64, error) {
		return u.Size, s.blobs.Commit(ctx, tx, u)
	})
}

// Link creates the artifact at path for a blob that is already stored (blob.ErrNotFound if it is not), without
// copying content: a cross-repository mount, or a second name for the same bytes.
func (s *Store) Link(ctx context.Context, repoID int64, path, digest string, opts PutOptions) (*Artifact, error) {
	return s.insert(ctx, repoID, path, digest, opts, func(tx pgx.Tx) (int64, error) {
		return s.blobs.Reference(ctx, tx, digest)
	})
}

// insert writes the artifact row in one transaction with ref, which records the blob and returns its size.
func (s *Store) insert(ctx context.Context, repoID int64, path, digest string, opts PutOptions, ref func(pgx.Tx) (int64, error)) (*Artifact, error) {
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	if opts.ContentType == "" {
		opts.ContentType = "application/octet-stream"
	}
	if opts.Metadata == nil {
		opts.Metadata = json.RawMessage("{}")
	}
	pkg := opts.Package
	if pkg == nil {
		pkg = &Package{}
	}
	var purl *string
	if pkg.PURL != "" {
		purl = &pkg.PURL
	}
	licenses := pkg.Licenses
	if licenses == nil {
		licenses = []string{}
	}
	var (
		a  *Artifact
		qr QuotaResult
	)
	// A transaction a failover interrupts is run again: it commits nothing outside the database, and the blob is
	// already in place.
	err := db.Tx(ctx, s.q, func(tx pgx.Tx) error {
		a, qr = nil, QuotaResult{}
		size, err := ref(tx)
		if err != nil {
			return err
		}
		// What the change adds to the repository's usage, for its quota. The row is locked, so it cannot be
		// deleted or overwritten before the change below; only a file another upload creates at this path meanwhile
		// is taken for a new one, which errs toward refusing.
		var oldSize *int64
		if err := tx.QueryRow(ctx, "SELECT size FROM artifacts WHERE repository_id = $1 AND path = $2 FOR UPDATE",
			repoID, path).Scan(&oldSize); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// What is stored at path, compared with what this change would store: the same file again (content,
		// content type, metadata, package coordinates, uploader) is not a change. The upsert below compares the
		// same columns.
		const same = `(blob_digest, content_type, metadata, purl, licenses, published_at, uploaded_by)`
		q := `INSERT INTO artifacts (repository_id, path, blob_digest, size, content_type, metadata, purl, licenses,
			published_at, uploaded_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, nullif($10, ''))`
		if opts.Overwrite {
			q += ` ON CONFLICT (repository_id, path) DO UPDATE SET blob_digest = excluded.blob_digest,
				size = excluded.size, content_type = excluded.content_type, metadata = excluded.metadata,
				purl = excluded.purl, licenses = excluded.licenses, published_at = excluded.published_at,
				uploaded_by = excluded.uploaded_by, updated_at = now()
				WHERE NOT artifacts.legal_hold AND artifacts.release_refs = 0
				  AND (artifacts.blob_digest, artifacts.content_type, artifacts.metadata, artifacts.purl,
				  artifacts.licenses, artifacts.published_at, artifacts.uploaded_by) IS DISTINCT FROM
				  (excluded.blob_digest, excluded.content_type, excluded.metadata, excluded.purl, excluded.licenses,
				  excluded.published_at, excluded.uploaded_by)`
		} else {
			// A file at path is checked below: the same file again is not a conflict. A client that retries an
			// upload whose commit it never saw acknowledged (a failover, a dropped connection) finds it stored.
			q += ` ON CONFLICT (repository_id, path) DO NOTHING`
		}
		// xmax is set on a row the upsert updated rather than inserted: the content was overwritten.
		var (
			overwritten bool
			got         *Artifact
		)
		for attempt := 0; ; attempt++ {
			row := tx.QueryRow(ctx, q+" RETURNING "+columns+", xmax <> 0", repoID, path, digest, size, opts.ContentType,
				opts.Metadata, purl, licenses, pkg.PublishedAt, opts.UploadedBy)
			got, err = scan(row, &overwritten)
			if !errors.Is(err, pgx.ErrNoRows) {
				break
			}
			// A file is at path, and it was not overwritten: it is held, in a release, the same file again, or
			// overwrites are not allowed.
			var (
				refs      int
				unchanged bool
			)
			held, err := scan(tx.QueryRow(ctx, "SELECT "+columns+", release_refs, "+same+` IS NOT DISTINCT FROM
				($3::text, $4::text, $5::jsonb, $6::text, $7::text[], $8::timestamptz, nullif($9::text, ''))
				FROM artifacts WHERE repository_id = $1 AND path = $2`,
				repoID, path, digest, opts.ContentType, opts.Metadata, purl, licenses, pkg.PublishedAt, opts.UploadedBy),
				&refs, &unchanged)
			switch {
			case errors.Is(err, pgx.ErrNoRows) && attempt == 0:
				continue // deleted meanwhile: insert again
			case err != nil:
				return err
			case unchanged:
				a = held
				return errUnchanged // the same file again: nothing to change, so roll back the new reference
			case !opts.Overwrite:
				return fmt.Errorf("%w: %s", ErrExists, path)
			case !held.LegalHold && refs > 0:
				return fmt.Errorf("%w: %s", ErrInRelease, path)
			default:
				return fmt.Errorf("%w: %s", ErrHeld, path)
			}
		}
		if err != nil {
			return err
		}
		a = got
		addBytes, addArtifacts := got.Size, int64(1)
		if oldSize != nil {
			addBytes, addArtifacts = got.Size-*oldSize, 0
		}
		if opts.Internal && oldSize != nil {
			addBytes = 0 // rewritten in place: counted, but never refused
		}
		if qr, err = CheckQuota(ctx, tx, repoID, addBytes, addArtifacts, opts.UploadedBy); err != nil {
			return err
		}
		if props, ok := deployProperties(ctx); ok {
			if err := replaceProperties(ctx, tx, got.ID, props); err != nil {
				return err
			}
		}
		if s.hook != nil {
			return s.hook.InTx(ctx, tx, Change{RepositoryID: repoID, Path: path, Digest: got.Digest, Size: got.Size,
				ContentType: got.ContentType, Overwritten: overwritten, UploadedBy: got.UploadedBy})
		}
		return nil
	})
	if err != nil && !errors.Is(err, errUnchanged) {
		return nil, err
	}
	if props, ok := deployProperties(ctx); ok && errors.Is(err, errUnchanged) {
		// The same file again: its row is unchanged, but the properties sent with it are still set.
		if _, err := s.SetProperties(ctx, repoID, path, props); err != nil {
			return nil, err
		}
	}
	if err == nil && s.hook != nil && !s.inTx {
		s.hook.Committed()
	}
	if err == nil {
		report := func() {
			qr.Log(s.log)
			if qr.Warning != "" {
				quota.Warn(ctx, qr.Warning)
			}
		}
		if s.afterCommit != nil {
			*s.afterCommit = append(*s.afterCommit, report)
		} else {
			report()
		}
	}
	return a, nil
}

// QuotaResult is what CheckQuota found.
type QuotaResult struct {
	// Warning describes the soft limit the repository is over, if any.
	Warning string
	// Crossed means this change took the repository over a soft limit it was under; Log reports it once the
	// change commits.
	Crossed    bool
	Repository string
	Usage      quota.Usage
	Limits     *quota.Limits
}

// Log logs a soft-limit crossing. Call it after the change committed.
func (q QuotaResult) Log(log *slog.Logger) {
	if q.Crossed {
		log.Warn("repository over its soft quota", "repo", q.Repository, "bytes", q.Usage.Bytes,
			"artifacts", q.Usage.Artifacts, "softBytes", q.Limits.SoftBytes, "softArtifacts", q.Limits.SoftArtifacts)
	}
}

// CheckQuota checks the repository's quota in the transaction of a change that added addBytes and addArtifacts
// (negative when it freed space), after the change's rows are written. It returns quota.ErrExceeded (roll back) if
// the change takes the repository over a hard limit, and a warning if the repository is over a soft limit.
// Crossing a soft limit is audited, as actor, in the transaction.
//
// A repository without limits costs one primary-key read. One with a hard limit is checked exactly across nodes:
// the check locks the repository's usage row, which every change of a repository with a hard limit does, so those
// changes are checked one after another, each against totals that include every change committed before it (its
// own delta was written by the usage triggers already). Repositories without a hard limit take no lock.
func CheckQuota(ctx context.Context, tx pgx.Tx, repoID, addBytes, addArtifacts int64, actor string) (QuotaResult, error) {
	var res QuotaResult
	// The limits are read from the repository's stored configuration (repo.LocalConfig.Quota), so a change made
	// on any node applies at once.
	var replica bool
	err := tx.QueryRow(ctx, `SELECT name, config #> '{local,quota}', config #> '{local,replica}' IS NOT NULL
		FROM repositories WHERE id = $1`, repoID).Scan(&res.Repository, &res.Limits, &replica)
	if err == nil && replica && res.Limits != nil {
		// A replica holds what its home accepted (ADR 0018): its usage is tracked and its soft limits warn, but a
		// hard limit refusing a change would only leave it behind its home.
		l := *res.Limits
		l.HardBytes, l.HardArtifacts = 0, 0
		res.Limits = &l
	}
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && res.Limits.IsZero()) {
		return QuotaResult{}, nil
	}
	if err != nil {
		return res, err
	}
	l := res.Limits
	if l.HardBytes > 0 || l.HardArtifacts > 0 {
		// Locked in its own statement: usage.Of below then starts after the lock is granted, and sees every change
		// committed by the transaction that held it.
		if _, err := tx.Exec(ctx, "SELECT 1 FROM repository_usage WHERE repository_id = $1 FOR UPDATE", repoID); err != nil {
			return res, err
		}
	}
	u, exceeded, err := usage.Of(ctx, tx, repoID)
	if errors.Is(err, pgx.ErrNoRows) {
		return QuotaResult{}, nil
	}
	if err != nil {
		return res, err
	}
	res.Usage = quota.Usage{Bytes: u.Bytes, Artifacts: u.Artifacts}
	if limit, err := l.Check(res.Usage, addBytes, addArtifacts); err != nil {
		metrics.QuotaRefusals.WithLabelValues(res.Repository, limit).Inc()
		return res, fmt.Errorf("%w (repository %s)", err, res.Repository)
	}
	res.Warning = l.Soft(res.Usage)
	if over := res.Warning != ""; over != exceeded {
		if _, err := tx.Exec(ctx, "UPDATE repository_usage SET soft_exceeded = $2 WHERE repository_id = $1",
			repoID, over); err != nil {
			return res, err
		}
		if over {
			res.Crossed = true
			if actor == "" {
				actor = "system"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO audit_log (actor, action, target, details)
				VALUES ($1, 'repository.quota.soft', $2, $3)`, actor, res.Repository, map[string]any{
				"bytes": res.Usage.Bytes, "artifacts": res.Usage.Artifacts, "softBytes": l.SoftBytes,
				"softArtifacts": l.SoftArtifacts}); err != nil {
				return res, err
			}
		}
	}
	if res.Warning != "" {
		metrics.QuotaWarnings.WithLabelValues(res.Repository).Inc()
	}
	return res, nil
}

var columns = ColumnsOf("")

// ColumnsOf returns the column list Scan expects, qualified by a table alias such as "a." (or "" for none), for
// queries in other packages that join artifacts.
func ColumnsOf(alias string) string {
	return alias + "id, " + alias + "repository_id, " + alias + "path, " + alias + "blob_digest, " + alias + "size, " +
		alias + "content_type, " + alias + "metadata, " + alias + "created_at, " + alias + "updated_at, " +
		alias + "last_downloaded_at, " + alias + "download_count, coalesce(" + alias + "purl, ''), " +
		alias + "licenses, " + alias + "published_at, " + alias + "legal_hold, coalesce(" + alias + "uploaded_by, '')"
}

func scan(row pgx.Row, extra ...any) (*Artifact, error) {
	var a Artifact
	err := row.Scan(append([]any{&a.ID, &a.RepositoryID, &a.Path, &a.Digest, &a.Size, &a.ContentType, &a.Metadata,
		&a.CreatedAt, &a.UpdatedAt, &a.LastDownloadedAt, &a.DownloadCount, &a.PURL, &a.Licenses, &a.PublishedAt, &a.LegalHold,
		&a.UploadedBy},
		extra...)...)
	if err != nil {
		return nil, err
	}
	if len(a.Licenses) == 0 {
		a.Licenses = nil
	}
	return &a, nil
}

// ScanWith reads a row selected with ColumnsOf followed by extra columns, which are scanned into extra.
func ScanWith(row pgx.Row, extra ...any) (*Artifact, error) { return scan(row, extra...) }

// Get returns the artifact at path.
func (s *Store) Get(ctx context.Context, repoID int64, path string) (*Artifact, error) {
	var a *Artifact
	err := db.Retry(ctx, s.q, func() (err error) {
		a, err = scan(s.q.QueryRow(ctx, "SELECT "+columns+" FROM artifacts WHERE repository_id = $1 AND path = $2", repoID, path))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return a, err
}

// Delete removes the artifact at path, unless it is under legal hold or part of a virtual repository release. Its
// blob is reclaimed by garbage collection once nothing references it.
func (s *Store) Delete(ctx context.Context, repoID int64, path string) error {
	// The hold and releases are checked by the DELETE itself, which re-reads a row a concurrent hold or release
	// just changed.
	var deleted bool
	err := db.Tx(ctx, s.q, func(tx pgx.Tx) error {
		deleted = false
		tag, err := tx.Exec(ctx, `DELETE FROM artifacts WHERE repository_id = $1 AND path = $2 AND NOT legal_hold
			AND release_refs = 0`, repoID, path)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		deleted = true
		if s.hook != nil {
			return s.hook.InTx(ctx, tx, Change{RepositoryID: repoID, Path: path, Deleted: true})
		}
		return nil
	})
	if err != nil {
		return err
	}
	if deleted {
		if s.hook != nil && !s.inTx {
			s.hook.Committed()
		}
		return nil
	}
	var held bool
	var refs int
	err = s.q.QueryRow(ctx, "SELECT legal_hold, release_refs FROM artifacts WHERE repository_id = $1 AND path = $2",
		repoID, path).Scan(&held, &refs)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	if err != nil {
		return err
	}
	if held {
		return fmt.Errorf("%w: %s", ErrHeld, path)
	}
	if refs > 0 {
		return fmt.Errorf("%w: %s", ErrInRelease, path)
	}
	return fmt.Errorf("%w: %s", ErrNotFound, path) // released and deleted by someone else in between
}

// SetMetadata replaces the metadata of the artifact at path, if it still holds digest, without touching its
// content or timestamps (age-based cleanup still sees the upload time). A held artifact is not changed.
func (s *Store) SetMetadata(ctx context.Context, repoID int64, path, digest string, meta json.RawMessage) (*Artifact, error) {
	a, err := s.update(ctx, repoID, path, `UPDATE artifacts SET metadata = $4
		WHERE repository_id = $1 AND path = $2 AND blob_digest = $3 AND NOT legal_hold RETURNING `+columns,
		repoID, path, digest, meta)
	if errors.Is(err, pgx.ErrNoRows) {
		if cur, gerr := s.Get(ctx, repoID, path); gerr == nil && cur.Digest == digest {
			return nil, fmt.Errorf("%w: %s", ErrHeld, path)
		}
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return a, err
}

// SetPURL replaces the package URL of the artifact at path, if it still holds digest, without touching its
// content or timestamps. The package URL is derived from the content, so a held artifact is changed too.
func (s *Store) SetPURL(ctx context.Context, repoID int64, path, digest, purl string) (*Artifact, error) {
	a, err := s.update(ctx, repoID, path, `UPDATE artifacts SET purl = nullif($4, '')
		WHERE repository_id = $1 AND path = $2 AND blob_digest = $3 RETURNING `+columns, repoID, path, digest, purl)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return a, err
}

// update runs an UPDATE of one artifact returning its columns, and tells the update hook in the same transaction.
// Without an update hook it is the single statement.
func (s *Store) update(ctx context.Context, repoID int64, path, q string, args ...any) (*Artifact, error) {
	if s.updated == nil {
		return scan(s.q.QueryRow(ctx, q, args...))
	}
	var a *Artifact
	err := db.Tx(ctx, s.q, func(tx pgx.Tx) error {
		var err error
		if a, err = scan(tx.QueryRow(ctx, q, args...)); err != nil {
			return err
		}
		return s.updatedInTx(ctx, tx, repoID, path)
	})
	return a, err
}

// SetLegalHold places or releases a legal hold on the artifact at path.
func (s *Store) SetLegalHold(ctx context.Context, repoID int64, path string, hold bool) (*Artifact, error) {
	return s.setHold(ctx, repoID, path, func(tx pgx.Tx) (*Artifact, error) {
		return scan(tx.QueryRow(ctx, `UPDATE artifacts SET legal_hold = $3 WHERE repository_id = $1 AND path = $2
			RETURNING `+columns, repoID, path, hold))
	})
}

// setHold runs update, which changes the hold on the artifact at path, with the repository share-locked.
func (s *Store) setHold(ctx context.Context, repoID int64, path string, update func(pgx.Tx) (*Artifact, error)) (*Artifact, error) {
	var a *Artifact
	err := pgx.BeginFunc(ctx, s.q, func(tx pgx.Tx) error {
		// Share-lock the repository row so a concurrent repository delete, which checks for holds under an
		// exclusive lock, either sees this hold or runs first.
		var one int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM repositories WHERE id = $1 FOR SHARE", repoID).Scan(&one); err != nil {
			return err
		}
		var err error
		if a, err = update(tx); err != nil {
			return err
		}
		return s.updatedInTx(ctx, tx, repoID, path)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return a, err
}

// byDigestSQL is ByDigest's query (exported to tests, which check its generic plan).
var byDigestSQL = `SELECT a.* FROM (SELECT DISTINCT unnest($2::bigint[]) AS id) r
	CROSS JOIN LATERAL (SELECT ` + columns + ` FROM artifacts
		WHERE blob_digest = $1 AND repository_id = r.id ORDER BY id + 0 LIMIT $3) a
	ORDER BY a.id LIMIT $3`

var bySHA1SQL = `SELECT ` + ColumnsOf("a.") + `, s.sha1 FROM unnest($1::text[]) s(sha1)
	CROSS JOIN LATERAL (SELECT f.id FROM blobs b
		CROSS JOIN (SELECT DISTINCT unnest($2::bigint[]) AS id) r
		CROSS JOIN LATERAL (SELECT id FROM artifacts WHERE blob_digest = b.digest AND repository_id = r.id
			ORDER BY id + 0 LIMIT $3) f
		WHERE b.sha1 = s.sha1 ORDER BY f.id LIMIT $3) x
	JOIN artifacts a ON a.id = x.id
	ORDER BY a.id`

// BySHA1 returns, for each of the SHA-1s (lower-case hex), up to limit artifacts (at most 1000) whose content has
// it, in the repositories repoIDs only, with SHA1 set, in one query. Each SHA-1 is looked up on the blobs_sha1
// index, then each content's files in each repository on its own, as ByDigest does, with both the digest and the
// repository in the index condition, so files in other repositories are never read. What remains depends on what
// is stored elsewhere: blob rows are global, so a SHA-1 some content has costs about one index probe per repository
// in repoIDs more than a SHA-1 no content has, whether or not repoIDs hold a file with it. Content whose SHA-1 is
// not known yet is not found.
func (s *Store) BySHA1(ctx context.Context, sha1s []string, repoIDs []int64, limit int) ([]*Artifact, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := s.q.Query(ctx, bySHA1SQL, sha1s, repoIDs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		var sha1 string
		a, err := scan(rows, &sha1)
		if err != nil {
			return nil, err
		}
		a.SHA1 = sha1
		out = append(out, a)
	}
	return out, rows.Err()
}

// ByDigest returns up to limit artifacts (at most 1000) whose content is the blob digest, in the repositories
// repoIDs only, ordered by id. Files in other repositories do not change the answer, nor the work: each repository
// is looked up on its own, with both the digest and the repository in the index condition of
// artifacts_blob_digest_repository (migration 22), so copies elsewhere are never read. Written as
// repository_id = ANY($2), the lookup would be fine with a plan made for its values; but pgx prepares its statements,
// and after five executions PostgreSQL may switch to a generic plan, which applies ANY($2) as a filter and reads
// every copy of the content (7.9 ms against 0.04 ms with 20,000 copies elsewhere). The lateral join has the same
// plan either way. Within a repository the copies are sorted by id + 0, not id: ordered by id, a content with many
// copies (or a small limit) makes the planner walk the primary key in id order, expecting an early match, and read
// every older file of the table first. So each repository named costs reading its own copies of the content, all of
// them, and nothing else.
func (s *Store) ByDigest(ctx context.Context, digest string, repoIDs []int64, limit int) ([]*Artifact, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := s.q.Query(ctx, byDigestSQL, digest, repoIDs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// List returns up to limit artifacts whose path starts with prefix and sorts after `after`, ordered by path.
func (s *Store) List(ctx context.Context, repoID int64, prefix, after string, limit int) ([]*Artifact, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := s.q.Query(ctx, "SELECT "+columns+` FROM artifacts
		WHERE repository_id = $1 AND starts_with(path, $2) AND path > $3 ORDER BY path LIMIT $4`,
		repoID, prefix, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListByteOrder is List in byte order of the paths (COLLATE "C"), and with `after` compared in that order: the files
// under prefix are found by a range scan of the artifacts_repository_path_c index, already in order, so a page costs
// the files on it whatever else the repository holds. List's order is the database's collation, which a prefix need
// not follow, so it reads the repository from `after` on and filters by prefix. For folder-wide work (deleting a
// folder, changing the properties of every file under it) that pages through one folder.
func (s *Store) ListByteOrder(ctx context.Context, repoID int64, prefix, after string, limit int) ([]*Artifact, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	q, args := listByteOrderQuery(repoID, prefix, after, limit)
	rows, err := s.q.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// listByteOrderQuery is ListByteOrder's query and its arguments.
func listByteOrderQuery(repoID int64, prefix, after string, limit int) (string, []any) {
	cond, args := prefixRange("path", prefix, 4)
	return "SELECT " + columns + ` FROM artifacts WHERE repository_id = $1 AND ` + cond + `
		AND path COLLATE "C" > $2 ORDER BY path COLLATE "C" LIMIT $3`, append([]any{repoID, after, limit}, args...)
}

// ListAt is List restricted to paths exactly depth segments below prefix (which ends with "/"): with depth 2,
// prefix+"a/b" but not prefix+"a" or prefix+"a/b/c". The filter runs in the database, so a deep subtree under
// prefix costs no transfer.
func (s *Store) ListAt(ctx context.Context, repoID int64, prefix string, depth int, after string, limit int) ([]*Artifact, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := s.q.Query(ctx, "SELECT "+columns+` FROM artifacts
		WHERE repository_id = $1 AND starts_with(path, $2) AND path > $3
			AND length(path) - length(replace(path, '/', '')) = $4
		ORDER BY path LIMIT $5`,
		repoID, prefix, after, strings.Count(prefix, "/")+depth-1, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Touch marks the artifacts at paths as updated now and returns the paths that do not exist. A format calls it
// when new content comes to depend on stored artifacts (an image manifest on its layers), so that a cleanup
// planned before the touch skips them; a cleanup that already ran shows as a missing path.
func (s *Store) Touch(ctx context.Context, repoID int64, paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	rows, err := s.q.Query(ctx, `UPDATE artifacts SET updated_at = now() WHERE repository_id = $1 AND path = ANY($2)
		RETURNING path`, repoID, paths)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(found))
	for _, p := range found {
		have[p] = true
	}
	var missing []string
	for _, p := range paths {
		if !have[p] {
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// BySubject lists the artifacts under prefix whose metadata names subject (metadata.subject), such as the
// signatures and SBOMs of an image manifest, in path order, at most limit.
func (s *Store) BySubject(ctx context.Context, repoID int64, prefix, subject string, limit int) ([]*Artifact, error) {
	rows, err := s.q.Query(ctx, "SELECT "+columns+` FROM artifacts
		WHERE repository_id = $1 AND metadata ? 'subject' AND metadata->>'subject' = $3 AND starts_with(path, $2)
		ORDER BY path LIMIT $4`, repoID, prefix, subject, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Artifact, error) { return scan(r) })
}

// downloadFlushDelay is how long download counts are collected before they are written. Writing every download
// as its own UPDATE made a popular artifact's row a lock hot spot: concurrent pulls queued on it and held pool
// connections while they waited.
const downloadFlushDelay = time.Second

// downloads collects download counts per artifact until they are flushed.
type downloads struct {
	mu        sync.Mutex
	pending   map[int64]int64
	scheduled bool
}

// RecordDownload counts a download. Counts are written in the background, at most downloadFlushDelay later, in
// one statement for every artifact downloaded meanwhile; a failure never fails the download.
func (s *Store) RecordDownload(id int64) {
	d := s.downloads
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending[id]++
	if !d.scheduled {
		d.scheduled = true
		time.AfterFunc(downloadFlushDelay, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := s.FlushDownloads(ctx); err != nil {
				s.log.Debug("record downloads", "err", err)
			}
		})
	}
}

// FlushDownloads writes the download counts collected so far. Counts that fail to be written are dropped.
func (s *Store) FlushDownloads(ctx context.Context) error {
	d := s.downloads
	d.mu.Lock()
	pending := d.pending
	d.pending, d.scheduled = map[int64]int64{}, false
	d.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(pending))
	for id := range pending {
		ids = append(ids, id)
	}
	slices.Sort(ids) // the same lock order on every node
	counts := make([]int64, len(ids))
	for i, id := range ids {
		counts[i] = pending[id]
	}
	var err error
	for range 2 { // concurrent flushes on two nodes can still deadlock; PostgreSQL aborts one, which retries
		_, err = s.pool.Exec(ctx, `UPDATE artifacts a SET download_count = a.download_count + d.n, last_downloaded_at = now()
			FROM unnest($1::bigint[], $2::bigint[]) AS d(id, n) WHERE a.id = d.id`, ids, counts)
		if err == nil {
			return nil
		}
	}
	return fmt.Errorf("record downloads of %d artifacts: %w", len(ids), err)
}

// TreeEntry is one name directly under a folder: a file, or a folder summarizing the artifacts below it.
type TreeEntry struct {
	Name      string    `json:"name"`
	Folder    bool      `json:"folder"`
	Artifacts int64     `json:"artifacts"`
	Size      int64     `json:"size"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Tree lists the files and folders directly under prefix (empty, or ending in "/"), folders first, at most limit.
func (s *Store) Tree(ctx context.Context, repoID int64, prefix string, limit int) ([]TreeEntry, error) {
	rows, err := s.q.Query(ctx, `SELECT name, folder, count(*), sum(size)::bigint, max(updated_at) FROM (
			SELECT split_part(rest, '/', 1) AS name, strpos(rest, '/') > 0 AS folder, size, updated_at FROM (
				SELECT substr(path, length($2) + 1) AS rest, size, updated_at FROM artifacts
				WHERE repository_id = $1 AND starts_with(path, $2)) x) y
		GROUP BY name, folder ORDER BY folder DESC, name LIMIT $3`, repoID, prefix, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[TreeEntry])
}

// PathInfo is the part of an artifact a listing needs.
type PathInfo struct {
	Path      string
	Size      int64
	UpdatedAt time.Time
}

// Paths lists the paths under prefix in order, at most limit, for listings that check permissions per path.
func (s *Store) Paths(ctx context.Context, repoID int64, prefix string, limit int) ([]PathInfo, error) {
	rows, err := s.q.Query(ctx, `SELECT path, size, updated_at FROM artifacts
		WHERE repository_id = $1 AND starts_with(path, $2) ORDER BY path LIMIT $3`, repoID, prefix, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[PathInfo])
}

// SearchHit is an artifact found by Search.
type SearchHit struct {
	RepositoryID int64
	Path         string
	Size         int64
	UpdatedAt    time.Time
	PURL         string
}

// Search finds artifacts in the given repositories whose path or package URL contains q (case-insensitive; empty
// matches every artifact) and that have every property in props, newest first. Each property filter is a lookup
// in the artifact_properties (key, value) index, so a search by property alone does not scan every artifact.
func (s *Store) Search(ctx context.Context, repoIDs []int64, q string, props []PropertyMatch, limit int) ([]SearchHit, error) {
	pattern := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
	args := []any{repoIDs, pattern, limit}
	var where strings.Builder
	for _, p := range props {
		args = append(args, p.Key)
		fmt.Fprintf(&where, " AND a.id IN (SELECT artifact_id FROM artifact_properties WHERE key = $%d", len(args))
		if !p.Any {
			args = append(args, p.Value)
			fmt.Fprintf(&where, " AND value = $%d", len(args))
		}
		where.WriteString(")")
	}
	rows, err := s.q.Query(ctx, `SELECT repository_id, path, size, updated_at, coalesce(purl, '') FROM artifacts a
		WHERE repository_id = ANY($1) AND ($2 = '%%' OR path ILIKE $2 OR purl ILIKE $2)`+where.String()+`
		ORDER BY updated_at DESC, id DESC LIMIT $3`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SearchHit])
}

// ByPURLPrefix finds artifacts in the given repositories whose package URL starts with prefix (case-sensitive),
// newest first: the files of a package's versions, given "pkg:npm/lodash@". The prefix match is served by the
// package URL's trigram index where pg_trgm is installed.
func (s *Store) ByPURLPrefix(ctx context.Context, repoIDs []int64, prefix string, limit int) ([]SearchHit, error) {
	pattern := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(prefix) + "%"
	rows, err := s.q.Query(ctx, `SELECT repository_id, path, size, updated_at, purl FROM artifacts
		WHERE repository_id = ANY($1) AND purl LIKE $2 ORDER BY updated_at DESC, id DESC LIMIT $3`, repoIDs, pattern, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SearchHit])
}
