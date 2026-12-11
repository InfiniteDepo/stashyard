// SPDX-License-Identifier: Apache-2.0

// Package artifact stores artifacts: a path in a repository pointing at a blob.
package artifact

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
)

// Errors.
var (
	ErrNotFound    = errors.New("artifact not found")
	ErrExists      = errors.New("artifact already exists and the repository does not allow overwrites")
	ErrInvalidPath = errors.New("invalid artifact path")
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
	pool  *pgxpool.Pool
	q     db.Conn // pool, or the connection given to With
	blobs *blob.Store
	log   *slog.Logger
}

// NewStore returns a Store.
func NewStore(pool *pgxpool.Pool, blobs *blob.Store, log *slog.Logger) *Store {
	return &Store{pool: pool, q: pool, blobs: blobs, log: log}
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
}

// Put commits an ingested upload as the artifact at path, in one transaction: when Put returns, the artifact is
// visible on every node. The upload is discarded if the commit fails.
func (s *Store) Put(ctx context.Context, repoID int64, path string, u *blob.Upload, opts PutOptions) (*Artifact, error) {
	defer u.Discard(ctx)
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	if opts.ContentType == "" {
		opts.ContentType = "application/octet-stream"
	}
	if opts.Metadata == nil {
		opts.Metadata = json.RawMessage("{}")
	}
	var a *Artifact
	err := pgx.BeginFunc(ctx, s.q, func(tx pgx.Tx) error {
		if err := s.blobs.Commit(ctx, tx, u); err != nil {
			return err
		}
		q := `INSERT INTO artifacts (repository_id, path, blob_digest, size, content_type, metadata)
			VALUES ($1, $2, $3, $4, $5, $6)`
		if opts.Overwrite {
			q += ` ON CONFLICT (repository_id, path) DO UPDATE SET blob_digest = excluded.blob_digest,
				size = excluded.size, content_type = excluded.content_type, metadata = excluded.metadata,
				updated_at = now()`
		}
		row := tx.QueryRow(ctx, q+" RETURNING "+columns, repoID, path, u.Digest, u.Size, opts.ContentType, opts.Metadata)
		got, err := scan(row)
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: %s", ErrExists, path)
		}
		a = got
		return err
	})
	if err != nil {
		return nil, err
	}
	return a, nil
}

const columns = `id, repository_id, path, blob_digest, size, content_type, metadata, created_at, updated_at,
	last_downloaded_at, download_count`

func scan(row pgx.Row) (*Artifact, error) {
	var a Artifact
	err := row.Scan(&a.ID, &a.RepositoryID, &a.Path, &a.Digest, &a.Size, &a.ContentType, &a.Metadata,
		&a.CreatedAt, &a.UpdatedAt, &a.LastDownloadedAt, &a.DownloadCount)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// Get returns the artifact at path.
func (s *Store) Get(ctx context.Context, repoID int64, path string) (*Artifact, error) {
	a, err := scan(s.q.QueryRow(ctx, "SELECT "+columns+" FROM artifacts WHERE repository_id = $1 AND path = $2", repoID, path))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return a, err
}

// Delete removes the artifact at path. Its blob is reclaimed by garbage collection once nothing references it.
func (s *Store) Delete(ctx context.Context, repoID int64, path string) error {
	tag, err := s.q.Exec(ctx, "DELETE FROM artifacts WHERE repository_id = $1 AND path = $2", repoID, path)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return nil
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

// RecordDownload bumps the download counters. It runs in the background and never fails the download.
func (s *Store) RecordDownload(id int64) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := s.pool.Exec(ctx, `UPDATE artifacts SET download_count = download_count + 1,
			last_downloaded_at = now() WHERE id = $1`, id); err != nil {
			s.log.Debug("record download", "artifact", id, "err", err)
		}
	}()
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}
