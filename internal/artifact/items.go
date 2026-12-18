// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ItemQuery is one page of a search over files (AQL, internal/artifactory/aql): the files of the given repositories
// for which a condition holds, in a given order, after a given position, at most Limit of them.
type ItemQuery struct {
	// Repos are the repositories searched; no other repository's file is ever read.
	Repos []int64
	// Cond is an SQL condition on a row of artifacts a, its blob b (LEFT JOIN) and its repository r, built by the
	// caller from fixed fragments only, with no value in its text: its parameters are numbered from 3 on ($1 is
	// Repos, $2 is Limit) and Args are their values. It may refer to $1.
	Cond string
	Args []any
	// Order are the SQL expressions (fixed fragments) results are sorted by, descending with Desc; repository and
	// path (in byte order) follow them, so the order is total.
	Order []string
	Desc  bool
	// After is the Key of the last item of the previous page; nil for the first page.
	After []any
	Limit int
	// Brief reads only each file's ID, repository and path (Item's other fields stay zero): enough for a result
	// that is a list of files, and with no column of the blob read, PostgreSQL leaves the join to blobs out unless
	// Cond or Order needs it.
	Brief bool
}

// Item is one file a search found.
type Item struct {
	ID           int64
	RepositoryID int64
	Path         string
	Size         int64
	CreatedAt    time.Time
	UpdatedAt    time.Time
	UploadedBy   string
	ContentType  string
	// Digest is the content's digest (sha256:<hex>); SHA1 and MD5 are in hex, empty until known.
	Digest string
	SHA1   string
	MD5    string
	// Key is the item's position in the order, set on the last item of a page only: the next page starts after it
	// (ItemQuery.After).
	Key []any
}

// Items reads one page of a search. Without Order, the files are read in (repository_id, path COLLATE "C") order,
// which the artifacts_repository_path_c index gives without sorting. A caller runs it in ReadOnly, whose statement
// timeout bounds every page.
func (s *Store) Items(ctx context.Context, q ItemQuery) ([]Item, error) {
	sql, args := q.SQL()
	rows, err := s.q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// One Item and one set of destinations for every row, copied out after each Scan: a page holds up to Limit
	// rows, and a fresh []any per row was most of what a large page allocated. Key, boxed values, is set on the
	// page's last item only, the one the next page starts after.
	out := make([]Item, 0, max(min(q.Limit, 10_001), 0))
	var it Item
	key := make([]any, len(q.Order)+2)
	dst := []any{&it.ID, &it.RepositoryID, &it.Path}
	if !q.Brief {
		dst = append(dst, &it.Size, &it.CreatedAt, &it.UpdatedAt, &it.UploadedBy, &it.ContentType, &it.Digest, &it.SHA1,
			&it.MD5)
	}
	for i := range key {
		dst = append(dst, &key[i])
	}
	for rows.Next() {
		if err := rows.Scan(dst...); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	if len(out) > 0 {
		out[len(out)-1].Key = key
	}
	return out, rows.Err()
}

// SQL is the query Items runs, and its arguments.
func (q ItemQuery) SQL() (string, []any) {
	order := append(append([]string{}, q.Order...), "a.repository_id", `a.path COLLATE "C"`)
	dir := ""
	cmp := ">"
	if q.Desc {
		dir, cmp = " DESC", "<"
	}
	args := append([]any{q.Repos, q.Limit}, q.Args...)
	cond := q.Cond
	if cond == "" {
		cond = "TRUE"
	}
	where := "a.repository_id = ANY($1::bigint[]) AND " + cond
	if q.After != nil {
		ph := make([]string, len(q.After))
		for i, v := range q.After {
			args = append(args, v)
			ph[i] = fmt.Sprintf("$%d", len(args))
		}
		where += " AND (" + strings.Join(order, ", ") + ") " + cmp + " (" + strings.Join(ph, ", ") + ")"
	}
	sorted := make([]string, len(order))
	for i, o := range order {
		sorted[i] = o + dir
	}
	cols := `a.id, a.repository_id, a.path, a.size, a.created_at, a.updated_at, coalesce(a.uploaded_by, ''),
			a.content_type, a.blob_digest, coalesce(b.sha1, ''), coalesce(b.md5, '')`
	if q.Brief {
		cols = "a.id, a.repository_id, a.path"
	}
	return `SELECT ` + cols + `, ` + strings.Join(order, ", ") + `
		FROM artifacts a JOIN repositories r ON r.id = a.repository_id LEFT JOIN blobs b ON b.digest = a.blob_digest
		WHERE ` + where + `
		ORDER BY ` + strings.Join(sorted, ", ") + `
		LIMIT $2`, args
}

// ItemProperty is one property of an item.
type ItemProperty struct {
	ArtifactID int64
	Key, Value string
}

// ItemProperties returns the properties of the given files, by file and key.
func (s *Store) ItemProperties(ctx context.Context, ids []int64) ([]ItemProperty, error) {
	rows, err := s.q.Query(ctx, `SELECT artifact_id, key, value FROM artifact_properties WHERE artifact_id = ANY($1)
		ORDER BY artifact_id, key COLLATE "C"`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ItemProperty])
}
