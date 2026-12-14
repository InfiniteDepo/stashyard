// SPDX-License-Identifier: Apache-2.0

package blob

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
)

// Upload sessions hold resumable, chunked uploads (the registry API's PATCH uploads) across nodes: each chunk is
// stored as a blob of its own and listed in a Postgres row, so the next chunk or the final request can land on any
// node. Finishing streams the parts, in order, into one verified upload. The part blobs are referenced by the
// session row until it is removed, then reclaimed by garbage collection.

// Errors.
var (
	ErrSessionNotFound = errors.New("blob: upload session not found")
	// ErrBadOffset means a chunk did not start where the session ends.
	ErrBadOffset = errors.New("blob: chunk does not start at the end of the upload")
)

// SessionTTL is how long an idle session lives. It is below DefaultGrace, so part blobs outlive their session.
const SessionTTL = 12 * time.Hour

func init() {
	ReferenceChecks = append(ReferenceChecks,
		"EXISTS (SELECT 1 FROM upload_sessions s, jsonb_array_elements(s.parts) p WHERE p->>'digest' = $1)")
}

// Part is one stored chunk.
type Part struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Session is an upload in progress.
type Session struct {
	ID           string
	RepositoryID int64
	// Scope is what the session is for, such as an image name; the format checks it on every request.
	Scope     string
	Parts     []Part
	Size      int64
	StartedAt time.Time
	UpdatedAt time.Time
}

const sessionColumns = "id, repository_id, scope, parts, size, started_at, updated_at"

func scanSession(row pgx.Row) (*Session, error) {
	var s Session
	var parts []byte
	if err := row.Scan(&s.ID, &s.RepositoryID, &s.Scope, &parts, &s.Size, &s.StartedAt, &s.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrSessionNotFound
		}
		return nil, err
	}
	if err := json.Unmarshal(parts, &s.Parts); err != nil {
		return nil, err
	}
	return &s, nil
}

// StartSession opens an empty session, and removes sessions idle for longer than SessionTTL.
func (s *Store) StartSession(ctx context.Context, repoID int64, scope string) (*Session, error) {
	if _, err := s.pool.Exec(ctx, "DELETE FROM upload_sessions WHERE updated_at < $1", time.Now().Add(-SessionTTL)); err != nil {
		return nil, err
	}
	return scanSession(s.pool.QueryRow(ctx, `INSERT INTO upload_sessions (id, repository_id, scope) VALUES ($1, $2, $3)
		RETURNING `+sessionColumns, randomID(), repoID, scope))
}

// Session returns an open session of the repository.
func (s *Store) Session(ctx context.Context, repoID int64, id string) (*Session, error) {
	return scanSession(s.pool.QueryRow(ctx, "SELECT "+sessionColumns+` FROM upload_sessions
		WHERE id = $1 AND repository_id = $2 AND updated_at >= $3`, id, repoID, time.Now().Add(-SessionTTL)))
}

// AppendChunk stores r as the next part. offset, if >= 0, must equal the session's current size; maxSize, if > 0,
// caps the session's total size. Concurrent appends to one session are serialized; the loser gets ErrBadOffset.
func (s *Store) AppendChunk(ctx context.Context, repoID int64, id string, offset int64, r io.Reader, maxSize int64) (*Session, error) {
	cur, err := s.Session(ctx, repoID, id)
	if err != nil {
		return nil, err
	}
	if offset >= 0 && offset != cur.Size {
		return cur, fmt.Errorf("%w: at %d, the upload has %d bytes", ErrBadOffset, offset, cur.Size)
	}
	exp := Expect{Size: -1}
	if maxSize > 0 {
		if cur.Size >= maxSize {
			return cur, fmt.Errorf("%w: %d bytes", ErrTooLarge, maxSize)
		}
		exp.MaxSize = maxSize - cur.Size
	}
	u, err := s.Ingest(ctx, r, exp)
	if err != nil {
		return nil, err
	}
	defer u.Discard(ctx)
	if u.Size == 0 {
		return cur, nil
	}
	var out *Session
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		locked, err := scanSession(tx.QueryRow(ctx, "SELECT "+sessionColumns+" FROM upload_sessions WHERE id = $1 AND repository_id = $2 FOR UPDATE", id, repoID))
		if err != nil {
			return err
		}
		if locked.Size != cur.Size {
			return fmt.Errorf("%w: another chunk arrived first", ErrBadOffset)
		}
		if err := s.Commit(ctx, tx, u); err != nil {
			return err
		}
		parts, err := json.Marshal(append(locked.Parts, Part{Digest: u.Digest, Size: u.Size}))
		if err != nil {
			return err
		}
		out, err = scanSession(tx.QueryRow(ctx, `UPDATE upload_sessions SET parts = $3, size = size + $4, updated_at = now()
			WHERE id = $1 AND repository_id = $2 RETURNING `+sessionColumns, id, repoID, parts, u.Size))
		return err
	})
	return out, err
}

// FinishSession streams the session's parts into one upload checked against exp. The session stays until
// DeleteSession, so a failed commit can be retried.
func (s *Store) FinishSession(ctx context.Context, sess *Session, exp Expect) (*Upload, error) {
	if exp.Size < 0 {
		exp.Size = sess.Size
	}
	if exp.Digest != "" && len(sess.Parts) == 1 && sess.Parts[0].Digest == exp.Digest {
		// One chunk with the right digest: it already is the blob, with the checksums its commit recorded (none if it
		// was stored before migration 0021; the backfill fills those).
		sums, err := s.Checksums(ctx, exp.Digest)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		return &Upload{Digest: exp.Digest, Size: sess.Size, SHA1: sums.SHA1, MD5: sums.MD5, store: s}, nil
	}
	pr, pw := io.Pipe()
	go func() {
		for _, p := range sess.Parts {
			rc, err := s.OpenOnce(ctx, p.Digest, p.Size) // parts are read once: never worth caching
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			_, err = io.Copy(pw, rc)
			_ = rc.Close()
			if err != nil {
				pw.CloseWithError(err)
				return
			}
		}
		_ = pw.Close()
	}()
	u, err := s.Ingest(ctx, pr, exp)
	_ = pr.Close()
	return u, err
}

// DeleteSession removes a session (finished or cancelled). Its part blobs are reclaimed by garbage collection.
func (s *Store) DeleteSession(ctx context.Context, repoID int64, id string) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM upload_sessions WHERE id = $1 AND repository_id = $2", id, repoID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrSessionNotFound
	}
	return err
}
