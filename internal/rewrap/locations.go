// SPDX-License-Identifier: Apache-2.0

package rewrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// value is one sealed secret, and where it is stored.
type value struct {
	ref    string // what it is, for messages
	sealed string
	err    error // the value could not be read (a sealed file whose blob is unreadable)

	id     int64    // its row: repositories.id, webhooks.id, idp_refresh_tokens.user_id or replication_peers.id
	path   []string // in repositories.config; the column, for replication peers
	repo   string   // the repository's name (repository credentials and sealed files)
	repoID int64    // sealed files
	file   format.SealedFile
	digest string // sealed files: the blob read
}

// change replaces a value with next, if it is still the stored value.
type change struct {
	v    value
	next string
}

// location is one place sealed secrets are stored.
type location struct {
	name string
	// page returns the values of up to limit rows after the row after (0: from the start), and the last row's
	// key; no rows means the end.
	page func(ctx context.Context, after int64, limit int) ([]value, int64, bool, error)
	// write stores each change's next value where its value still is, and returns how many it stored. A value
	// changed meanwhile is left alone: its writer sealed it with the current key.
	write func(ctx context.Context, changes []change) (int, error)
}

func (s *Store) locations() []location {
	return []location{
		{name: "repository credentials", page: s.repoPage, write: s.repoWrite},
		{name: "webhook secrets", page: s.webhookPage, write: s.webhookWrite},
		{name: "identity provider tokens", page: s.idpPage, write: s.idpWrite},
		{name: "sealed repository files", page: s.filePage, write: s.fileWrite},
		{name: "replication peer keys", page: s.peerPage, write: s.peerWrite},
	}
}

// exportSecrets are the sealed fields of an export target, in repositories.config exportTargets[].sealed.
var exportSecrets = []string{"accountKey", "sasToken", "secretAccessKey"}

// repoPage reads remote passwords and export target secrets from repositories.config.
func (s *Store) repoPage(ctx context.Context, after int64, limit int) ([]value, int64, bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, coalesce(config->'remote'->>'sealedPassword', ''),
		coalesce(config->'exportTargets', '[]'::jsonb) FROM repositories WHERE id > $1 ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	var (
		out  []value
		last int64
		seen bool
	)
	for rows.Next() {
		var (
			id       int64
			name, pw string
			targets  []byte
		)
		if err := rows.Scan(&id, &name, &pw, &targets); err != nil {
			return nil, 0, false, err
		}
		last, seen = id, true
		if pw != "" {
			out = append(out, value{ref: fmt.Sprintf("repository %s: remote password", name), sealed: pw, id: id,
				path: []string{"remote", "sealedPassword"}, repo: name})
		}
		var ts []struct {
			Name   string            `json:"name"`
			Sealed map[string]string `json:"sealed"`
		}
		if err := json.Unmarshal(targets, &ts); err != nil {
			return nil, 0, false, fmt.Errorf("repository %s: export targets: %w", name, err)
		}
		for i, t := range ts {
			for _, f := range exportSecrets {
				if v := t.Sealed[f]; v != "" {
					out = append(out, value{ref: fmt.Sprintf("repository %s: export target %s %s", name, t.Name, f),
						sealed: v, id: id, path: []string{"exportTargets", strconv.Itoa(i), "sealed", f}, repo: name})
				}
			}
		}
	}
	return out, last, seen, rows.Err()
}

func (s *Store) repoWrite(ctx context.Context, changes []change) (int, error) {
	var n int
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		n = 0
		changed := map[string]bool{}
		for _, c := range changes {
			// Only where the value is still the one read: an update meanwhile wins.
			tag, err := tx.Exec(ctx, `UPDATE repositories SET config = jsonb_set(config, $2::text[], to_jsonb($4::text))
				WHERE id = $1 AND config #>> $2::text[] = $3`, c.v.id, c.v.path, c.v.sealed, c.next)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				n++
				changed[c.v.repo] = true
			}
		}
		// Every node drops its cached copy, which holds the old value.
		for name := range changed {
			if err := notify.Publish(ctx, tx, repo.Topic, name); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

func (s *Store) webhookPage(ctx context.Context, after int64, limit int) ([]value, int64, bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT w.id, coalesce(r.name, ''), w.secret FROM webhooks w
		LEFT JOIN repositories r ON r.id = w.repository_id WHERE w.id > $1 ORDER BY w.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	var (
		out  []value
		last int64
		seen bool
	)
	for rows.Next() {
		var (
			id           int64
			repo, sealed string
		)
		if err := rows.Scan(&id, &repo, &sealed); err != nil {
			return nil, 0, false, err
		}
		last, seen = id, true
		ref := fmt.Sprintf("global webhook %d: secret", id)
		if repo != "" {
			ref = fmt.Sprintf("webhook %d of repository %s: secret", id, repo)
		}
		out = append(out, value{ref: ref, sealed: sealed, id: id})
	}
	return out, last, seen, rows.Err()
}

func (s *Store) webhookWrite(ctx context.Context, changes []change) (int, error) {
	return s.casWrite(ctx, changes, "UPDATE webhooks SET secret = $3 WHERE id = $1 AND secret = $2")
}

func (s *Store) idpPage(ctx context.Context, after int64, limit int) ([]value, int64, bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT t.user_id, u.username, t.provider, t.sealed FROM idp_refresh_tokens t
		JOIN users u ON u.id = t.user_id WHERE t.user_id > $1 ORDER BY t.user_id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	var (
		out  []value
		last int64
		seen bool
	)
	for rows.Next() {
		var (
			id                     int64
			user, provider, sealed string
		)
		if err := rows.Scan(&id, &user, &provider, &sealed); err != nil {
			return nil, 0, false, err
		}
		last, seen = id, true
		out = append(out, value{ref: fmt.Sprintf("user %s: %s token", user, provider), sealed: sealed, id: id})
	}
	return out, last, seen, rows.Err()
}

func (s *Store) idpWrite(ctx context.Context, changes []change) (int, error) {
	// checked_at is left alone: the token was not checked. A periodic check that read the old value finds it
	// replaced and leaves the row to the next check.
	return s.casWrite(ctx, changes, "UPDATE idp_refresh_tokens SET sealed = $3 WHERE user_id = $1 AND sealed = $2")
}

// peerColumns are the sealed columns of replication_peers: the key this site presents to the peer, and the link
// key sealed values cross sites with, and the next one during a rotation.
var peerColumns = map[string]string{"sealed_key": "key", "sealed_link_key": "link key",
	"sealed_next_link_key": "next link key"}

// peerPage reads the sealed keys of replication peers, a value for each column that is set.
func (s *Store) peerPage(ctx context.Context, after int64, limit int) ([]value, int64, bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, coalesce(sealed_key, ''), coalesce(sealed_link_key, ''),
			coalesce(sealed_next_link_key, '')
		FROM replication_peers WHERE id > $1 ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	var (
		out  []value
		last int64
		seen bool
	)
	for rows.Next() {
		var (
			id                       int64
			name, key, linkKey, next string
		)
		if err := rows.Scan(&id, &name, &key, &linkKey, &next); err != nil {
			return nil, 0, false, err
		}
		last, seen = id, true
		for _, v := range []struct{ col, sealed string }{
			{"sealed_key", key}, {"sealed_link_key", linkKey}, {"sealed_next_link_key", next},
		} {
			if v.sealed != "" {
				out = append(out, value{ref: fmt.Sprintf("replication peer %s: %s", name, peerColumns[v.col]),
					sealed: v.sealed, id: id, path: []string{v.col}})
			}
		}
	}
	return out, last, seen, rows.Err()
}

func (s *Store) peerWrite(ctx context.Context, changes []change) (int, error) {
	return s.casWriteBy(ctx, changes, func(c change) (string, error) {
		col := c.v.path[0]
		if _, ok := peerColumns[col]; !ok {
			return "", fmt.Errorf("%s: no sealed column %q", c.v.ref, col)
		}
		return "UPDATE replication_peers SET " + col + " = $3 WHERE id = $1 AND " + col + " = $2", nil
	})
}

// casWrite runs update (with $1 the row, $2 the value read, $3 the new value) for each change, in one
// transaction.
func (s *Store) casWrite(ctx context.Context, changes []change, update string) (int, error) {
	return s.casWriteBy(ctx, changes, func(change) (string, error) { return update, nil })
}

// casWriteBy is casWrite with the update chosen per change.
func (s *Store) casWriteBy(ctx context.Context, changes []change, update func(change) (string, error)) (int, error) {
	var n int
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		n = 0
		for _, c := range changes {
			q, err := update(c)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, q, c.v.id, c.v.sealed, c.next)
			if err != nil {
				return err
			}
			n += int(tag.RowsAffected())
		}
		return nil
	})
	return n, err
}

// maxSealedFile caps a sealed file read: they hold a key or a token.
const maxSealedFile = 1 << 20

// sealedFiles lists the formats' sealed files by format name.
func sealedFiles() ([]string, []string, map[string]format.SealedFile) {
	var formats, paths []string
	files := map[string]format.SealedFile{}
	for _, f := range format.All() {
		if sl, ok := f.(format.Sealer); ok {
			for _, sf := range sl.SealedFiles() {
				formats, paths = append(formats, f.Name()), append(paths, sf.Path)
				files[f.Name()+"\x00"+sf.Path] = sf
			}
		}
	}
	return formats, paths, files
}

// filePage reads the formats' sealed files (format.Sealer), by repository.
func (s *Store) filePage(ctx context.Context, after int64, limit int) ([]value, int64, bool, error) {
	formats, paths, files := sealedFiles()
	if len(formats) == 0 {
		return nil, 0, false, nil
	}
	// Repositories first, then each one's files by the (repository_id, path) index.
	rows, err := s.pool.Query(ctx, `WITH rs AS (SELECT id, name, format FROM repositories
			WHERE id > $1 AND format = ANY($3::text[]) ORDER BY id LIMIT $2)
		SELECT rs.id, rs.name, rs.format, coalesce(f.path, ''), coalesce(a.blob_digest, ''), coalesce(a.size, 0)
		FROM rs LEFT JOIN unnest($3::text[], $4::text[]) AS f(format, path) ON f.format = rs.format
		LEFT JOIN artifacts a ON a.repository_id = rs.id AND a.path = f.path ORDER BY rs.id`, after, limit, formats, paths)
	if err != nil {
		return nil, 0, false, err
	}
	type file struct {
		repoID             int64
		name, fmt, path, d string
		size               int64
	}
	var (
		found []file
		last  int64
		seen  bool
	)
	for rows.Next() {
		var f file
		if err := rows.Scan(&f.repoID, &f.name, &f.fmt, &f.path, &f.d, &f.size); err != nil {
			rows.Close()
			return nil, 0, false, err
		}
		last, seen = f.repoID, true
		if f.d != "" {
			found = append(found, f)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, false, err
	}
	var out []value
	for _, f := range found {
		v := value{ref: fmt.Sprintf("repository %s: %s", f.name, f.path), repo: f.name, repoID: f.repoID,
			file: files[f.fmt+"\x00"+f.path], digest: f.d}
		v.sealed, v.err = s.readFile(ctx, f.d, f.size)
		out = append(out, v)
	}
	return out, last, seen, nil
}

func (s *Store) readFile(ctx context.Context, digest string, size int64) (string, error) {
	if v, ok := s.files.Load(digest); ok {
		return v.(string), nil
	}
	if size > maxSealedFile {
		return "", fmt.Errorf("%d bytes: too large for a sealed file", size)
	}
	rc, err := s.blobs.Open(ctx, digest, size, 0, size)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxSealedFile))
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	s.files.Store(digest, v)
	return v, nil
}

// fileWrite stores each re-wrapped file as a new blob, under the file's lock, which its writers hold too, and only
// if the file still has the content read.
func (s *Store) fileWrite(ctx context.Context, changes []change) (int, error) {
	n := 0
	for _, c := range changes {
		err := db.WithLock(ctx, s.pool, db.LockKey(c.v.file.Lock(c.v.repo)...), func(ctx context.Context, _ *pgxpool.Conn) error {
			a, err := s.artifacts.Get(ctx, c.v.repoID, c.v.file.Path)
			if errors.Is(err, artifact.ErrNotFound) {
				return nil // removed meanwhile
			}
			if err != nil {
				return err
			}
			if a.Digest != c.v.digest {
				return nil // replaced meanwhile
			}
			upl, err := s.blobs.Ingest(ctx, strings.NewReader(c.next), blob.Expect{Size: int64(len(c.next))})
			if err != nil {
				return err
			}
			defer upl.Discard(ctx)
			// Put's transaction runs under the lock's fence: it commits only while the lock is held.
			if _, err := s.artifacts.Put(ctx, c.v.repoID, c.v.file.Path, upl, artifact.PutOptions{
				ContentType: a.ContentType, Overwrite: true, Internal: true, UploadedBy: a.UploadedBy}); err != nil {
				return err
			}
			n++
			return nil
		})
		if err != nil {
			return n, fmt.Errorf("%s: %w", c.v.ref, err)
		}
	}
	return n, nil
}
