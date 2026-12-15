// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrTooExpensive means a read-only query ran past its statement timeout (ReadOnly).
var ErrTooExpensive = errors.New("query too expensive")

// ReadOnly runs fn with a Store whose queries run in one read-only transaction, each statement of which is
// cancelled after timeout (SET LOCAL statement_timeout); a cancelled statement is ErrTooExpensive.
func (s *Store) ReadOnly(ctx context.Context, timeout time.Duration, fn func(*Store) error) error {
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", timeout.Milliseconds())); err != nil {
			return err
		}
		return fn(s.With(tx))
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57014" && ctx.Err() == nil {
		return fmt.Errorf("%w: it ran longer than %s", ErrTooExpensive, timeout)
	}
	return err
}

// FileEntry is a file under a folder, as storage listings show it.
type FileEntry struct {
	Path       string
	Size       int64
	CreatedAt  time.Time
	UpdatedAt  time.Time
	UploadedBy string
	// SHA1 is the content's SHA-1, in hex; empty until known (ADR 0020, migration 0021).
	SHA1 string
	// HasProperties reports whether the file has properties.
	HasProperties bool
}

// ChildEntry is one name directly under a folder: a file, or a folder summarising the files below it.
type ChildEntry struct {
	Name   string
	Folder bool
	// CreatedAt is the oldest file's creation, UpdatedAt the newest update, below a folder.
	CreatedAt time.Time
	UpdatedAt time.Time
	// Size, SHA1 and HasProperties are a file's (zero for a folder).
	Size          int64
	SHA1          string
	HasProperties bool
}

// hiddenPatterns are LIKE patterns matching the paths in the folders hidden (format.Hidden): <h>/... at the root
// and .../<h>/... below it.
func hiddenPatterns(hidden []string) []string {
	esc := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
	out := []string{}
	for _, h := range hidden {
		out = append(out, esc.Replace(h)+"/%", "%/"+esc.Replace(h)+"/%")
	}
	return out
}

// Files lists the files under prefix (empty, or ending in "/") in path order after `after`, at most limit, leaving
// out every path in a hidden folder (format.Hidden's folders, given as hidden) in the query itself.
func (s *Store) Files(ctx context.Context, repoID int64, prefix string, hidden []string, after string, limit int) ([]FileEntry, error) {
	rows, err := s.q.Query(ctx, `SELECT a.path, a.size, a.created_at, a.updated_at, coalesce(a.uploaded_by, ''),
			coalesce(b.sha1, ''), EXISTS (SELECT 1 FROM artifact_properties p WHERE p.artifact_id = a.id)
		FROM artifacts a LEFT JOIN blobs b ON b.digest = a.blob_digest
		WHERE a.repository_id = $1 AND starts_with(a.path, $2) AND a.path > $3 AND NOT (a.path LIKE ANY ($4))
		ORDER BY a.path LIMIT $5`, repoID, prefix, after, hiddenPatterns(hidden), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[FileEntry])
}

// Children lists the names directly under prefix (empty, or ending in "/"), in name order, at most limit: each
// file, and each folder with the oldest creation and newest update of the files below it. Paths in a hidden folder
// (format.Hidden's folders, given as hidden) are left out in the query itself, so a folder holding only such paths
// is not listed.
func (s *Store) Children(ctx context.Context, repoID int64, prefix string, hidden []string, limit int) ([]ChildEntry, error) {
	rows, err := s.q.Query(ctx, `SELECT name, folder, min(created_at), max(updated_at), coalesce(sum(size) FILTER (WHERE NOT folder), 0)::bigint,
			coalesce(max(sha1), ''), coalesce(bool_or(props), false) FROM (
			SELECT split_part(rest, '/', 1) AS name, strpos(rest, '/') > 0 AS folder, created_at, updated_at, size,
				CASE WHEN strpos(rest, '/') = 0 THEN (SELECT b.sha1 FROM blobs b WHERE b.digest = x.blob_digest) END AS sha1,
				CASE WHEN strpos(rest, '/') = 0 THEN EXISTS (SELECT 1 FROM artifact_properties p WHERE p.artifact_id = x.id) END AS props
			FROM (SELECT id, blob_digest, substr(path, length($2) + 1) AS rest, created_at, updated_at, size FROM artifacts
				WHERE repository_id = $1 AND starts_with(path, $2) AND NOT (path LIKE ANY ($3))) x) y
		GROUP BY name, folder ORDER BY name, folder LIMIT $4`, repoID, prefix, hiddenPatterns(hidden), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ChildEntry])
}
