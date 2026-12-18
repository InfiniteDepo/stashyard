// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrTooExpensive means a read-only query ran past its statement timeout (ReadOnly).
var ErrTooExpensive = errors.New("query too expensive")

// ReadOnly runs fn with a Store whose queries run in one read-only transaction, each statement of which is
// cancelled after timeout (SET LOCAL statement_timeout); a cancelled statement is ErrTooExpensive.
func (s *Store) ReadOnly(ctx context.Context, timeout time.Duration, fn func(*Store) error) error {
	return s.readOnly(ctx, timeout, false, fn)
}

// ReadOnlySearch is ReadOnly for searches whose criteria are patterns (AQL, the Artifactory quick searches), and plans each
// statement for its arguments (SET LOCAL plan_cache_mode = force_custom_plan). pgx prepares statements and reuses
// them, and after five runs on a connection PostgreSQL may switch to a generic plan, made without the arguments:
// for a name criterion that is the trigram index on paths, which reads every path for a pattern matching them all
// (a name of *), where a plan for the pattern reads the paths in order and stops at the page's end.
func (s *Store) ReadOnlySearch(ctx context.Context, timeout time.Duration, fn func(*Store) error) error {
	return s.readOnly(ctx, timeout, true, fn)
}

func (s *Store) readOnly(ctx context.Context, timeout time.Duration, customPlans bool, fn func(*Store) error) error {
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", timeout.Milliseconds())); err != nil {
			return err
		}
		if customPlans {
			if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode = force_custom_plan"); err != nil {
				return err
			}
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
	// SHA256 is the content's SHA-256, in hex.
	SHA256 string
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
	// Size, SHA1, SHA256 and HasProperties are a file's (zero for a folder).
	Size          int64
	SHA1          string
	SHA256        string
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

// PrefixUpper is the least string above every string that starts with prefix, in byte order (COLLATE "C"): prefix
// with its last character replaced by the next one, after dropping trailing characters that have no next one
// (U+10FFFF). ok is false when there is none: an empty prefix, one of such characters only, or one that is not valid
// UTF-8 (which no stored path is). It works by character rather than by byte so the bound is valid UTF-8, which
// PostgreSQL requires of text; UTF-8 sorts bytewise in code point order, so the range is exact.
func PrefixUpper(prefix string) (upper string, ok bool) {
	if !utf8.ValidString(prefix) {
		return "", false
	}
	rs := []rune(prefix)
	for len(rs) > 0 {
		last := rs[len(rs)-1]
		if last == utf8.MaxRune {
			rs = rs[:len(rs)-1]
			continue
		}
		next := last + 1
		if next >= 0xD800 && next <= 0xDFFF { // surrogates are not characters
			next = 0xE000
		}
		rs[len(rs)-1] = next
		return string(rs), true
	}
	return "", false
}

// prefixRange is the condition, on column, that it lies in the range of strings starting with prefix, in byte order
// (COLLATE "C", served by the artifacts_repository_path_c index), with the arguments it takes from position n on.
// starts_with stays the exact test; the range lets the index find the files under prefix without reading the others.
func prefixRange(column, prefix string, n int) (string, []any) {
	cond := fmt.Sprintf("starts_with(%[1]s, $%[2]d) AND %[1]s COLLATE \"C\" >= $%[2]d", column, n)
	args := []any{prefix}
	if upper, ok := PrefixUpper(prefix); ok {
		cond += fmt.Sprintf(" AND %s COLLATE \"C\" < $%d", column, n+1)
		args = append(args, upper)
	}
	return cond, args
}

// Files lists the files under prefix (empty, or ending in "/") after `after`, in byte order of their paths
// (COLLATE "C"), at most limit, leaving out every path in a hidden folder (format.Hidden's folders, given as hidden)
// in the query itself. The files are found by an index range scan: only those under prefix are read. HasProperties is
// read only with props (otherwise false): it is a lookup per file.
func (s *Store) Files(ctx context.Context, repoID int64, prefix string, hidden []string, after string, limit int,
	props bool) ([]FileEntry, error) {
	q, args := filesQuery(repoID, prefix, hidden, after, limit, props)
	rows, err := s.q.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// Scanned by hand into one FileEntry, without CollectRows' reflection per row: a listing reads up to thousands.
	out := make([]FileEntry, 0, max(min(limit, 10_001), 0))
	var f FileEntry
	dst := []any{&f.Path, &f.Size, &f.CreatedAt, &f.UpdatedAt, &f.UploadedBy, &f.SHA1, &f.SHA256, &f.HasProperties}
	for rows.Next() {
		if err := rows.Scan(dst...); err != nil {
			return nil, err
		}
		f.SHA256 = strings.TrimPrefix(f.SHA256, "sha256:")
		out = append(out, f)
	}
	return out, rows.Err()
}

// filesQuery is Files' query and its arguments.
func filesQuery(repoID int64, prefix string, hidden []string, after string, limit int, props bool) (string, []any) {
	cond, args := prefixRange("a.path", prefix, 5)
	hasProps := "false"
	if props {
		hasProps = "EXISTS (SELECT 1 FROM artifact_properties p WHERE p.artifact_id = a.id)"
	}
	return `SELECT a.path, a.size, a.created_at, a.updated_at, coalesce(a.uploaded_by, ''),
			coalesce(b.sha1, ''), a.blob_digest, ` + hasProps + `
		FROM artifacts a LEFT JOIN blobs b ON b.digest = a.blob_digest
		WHERE a.repository_id = $1 AND ` + cond + ` AND a.path COLLATE "C" > $2 AND NOT (a.path LIKE ANY ($3))
		ORDER BY a.path COLLATE "C" LIMIT $4`, append([]any{repoID, after, hiddenPatterns(hidden), limit}, args...)
}

// Children lists the names directly under prefix (empty, or ending in "/"), in byte order (COLLATE "C"), at most
// limit: each file, and each folder with the oldest creation and newest update of the files below it. Paths in a
// hidden folder (format.Hidden's folders, given as hidden) are left out in the query itself, so a folder holding only
// such paths is not listed. Only the files under prefix are read (an index range scan). A file's SHA1, SHA256 and
// HasProperties are read only with detail (otherwise empty and false): they are lookups per file, which folder info,
// listing only names, does without.
func (s *Store) Children(ctx context.Context, repoID int64, prefix string, hidden []string, limit int,
	detail bool) ([]ChildEntry, error) {
	q, args := childrenQuery(repoID, prefix, hidden, limit, detail)
	rows, err := s.q.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ChildEntry])
}

// childrenQuery is Children's query and its arguments.
func childrenQuery(repoID int64, prefix string, hidden []string, limit int, detail bool) (string, []any) {
	cond, args := prefixRange("path", prefix, 4)
	fileDetail := `CASE WHEN strpos(rest, '/') = 0 THEN (SELECT b.sha1 FROM blobs b WHERE b.digest = x.blob_digest) END AS sha1,
				CASE WHEN strpos(rest, '/') = 0 THEN substr(x.blob_digest, 8) END AS sha256,
				CASE WHEN strpos(rest, '/') = 0 THEN EXISTS (SELECT 1 FROM artifact_properties p WHERE p.artifact_id = x.id) END AS props`
	if !detail {
		fileDetail = `NULL::text AS sha1, NULL::text AS sha256, NULL::boolean AS props`
	}
	return `SELECT name, folder, min(created_at), max(updated_at), coalesce(sum(size) FILTER (WHERE NOT folder), 0)::bigint,
			coalesce(max(sha1), ''), coalesce(max(sha256), ''), coalesce(bool_or(props), false) FROM (
			SELECT split_part(rest, '/', 1) AS name, strpos(rest, '/') > 0 AS folder, created_at, updated_at, size,
				` + fileDetail + `
			FROM (SELECT id, blob_digest, substr(path, length($4) + 1) AS rest, created_at, updated_at, size FROM artifacts
				WHERE repository_id = $1 AND ` + cond + ` AND NOT (path LIKE ANY ($2))) x) y
		GROUP BY name, folder ORDER BY name COLLATE "C", folder LIMIT $3`,
		append([]any{repoID, hiddenPatterns(hidden), limit}, args...)
}
