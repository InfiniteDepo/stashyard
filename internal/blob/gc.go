// SPDX-License-Identifier: Apache-2.0

package blob

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/storage"
)

// DefaultGrace is the minimum time a blob stays after it was last committed or referenced, so in-flight uploads
// and multi-step pushes (an image's layers before its manifest) are never collected.
const DefaultGrace = 24 * time.Hour

// ReferenceChecks are SQL boolean expressions, with the digest as $1, that are true when something still refers
// to a blob. Formats that keep blob references in their own tables append to this list at init time.
var ReferenceChecks = []string{
	"EXISTS (SELECT 1 FROM artifacts WHERE blob_digest = $1)",
}

// GCOptions configures a collection.
type GCOptions struct {
	// Grace is how long a blob or orphaned object survives after it was last committed or referenced.
	Grace time.Duration
	// UploadGrace is how long a temporary upload may sit before it counts as abandoned. Zero means Grace.
	// It must exceed the longest time between Ingest and Commit (for example a slow chunked upload).
	UploadGrace time.Duration
}

// GCStats summarises one collection.
type GCStats struct {
	Blobs        int   // unreferenced blob rows and objects deleted
	Orphans      int   // objects without a blob row deleted
	Uploads      int   // stale temporary uploads deleted
	Sessions     int   // expired upload sessions deleted
	BytesFreed   int64 // size of deleted blobs and orphans
	Errors       int
	LastErrorMsg string
}

// GC deletes blobs nothing has referenced for longer than grace, objects with no blob row (left by rolled-back
// commits), and abandoned temporary uploads. It is safe to run on several nodes at once and alongside uploads.
func (s *Store) GC(ctx context.Context, opts GCOptions, log *slog.Logger) (GCStats, error) {
	var st GCStats
	now := time.Now()
	cutoff := now.Add(-opts.Grace)
	uploadGrace := opts.UploadGrace
	if uploadGrace == 0 {
		uploadGrace = opts.Grace
	}
	uploadCutoff := now.Add(-uploadGrace)
	fail := func(what string, err error) {
		st.Errors++
		st.LastErrorMsg = fmt.Sprintf("%s: %v", what, err)
		log.Warn("gc error", "what", what, "err", err)
	}

	// 0. Upload sessions idle past SessionTTL; their part blobs go with step 1 once past grace.
	if tag, err := s.pool.Exec(ctx, "DELETE FROM upload_sessions WHERE updated_at < $1", now.Add(-SessionTTL)); err != nil {
		fail("upload sessions", err)
	} else {
		st.Sessions = int(tag.RowsAffected())
	}

	// 1. Unreferenced blob rows.
	rows, err := s.pool.Query(ctx, `SELECT digest FROM blobs WHERE touched_at < $1`, cutoff)
	if err != nil {
		return st, err
	}
	candidates, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return st, err
	}
	for _, digest := range candidates {
		freed, deleted, err := s.collectBlob(ctx, digest, cutoff)
		if err != nil {
			fail("blob "+digest, err)
			continue
		}
		if deleted {
			st.Blobs++
			st.BytesFreed += freed
		}
	}

	// 2. Objects under blobs/ with no row, and 3. stale temporary uploads.
	err = s.storage.List(ctx, "blobs/sha256/", func(info storage.Info) error {
		if info.ModTime.After(cutoff) {
			return nil
		}
		hexDigest := info.Key[strings.LastIndex(info.Key, "/")+1:]
		digest := "sha256:" + hexDigest
		if !ValidDigest(digest) || Key(digest) != info.Key {
			return nil // not ours; leave it alone
		}
		deleted, err := s.collectOrphan(ctx, digest, info.Size)
		if err != nil {
			fail("orphan "+digest, err)
		} else if deleted {
			st.Orphans++
			st.BytesFreed += info.Size
		}
		return ctx.Err()
	})
	if err != nil {
		return st, err
	}
	err = s.storage.List(ctx, "uploads/", func(info storage.Info) error {
		if info.ModTime.Before(uploadCutoff) {
			if err := s.storage.Delete(ctx, info.Key); err != nil {
				fail("upload "+info.Key, err)
			} else {
				st.Uploads++
			}
		}
		return ctx.Err()
	})
	return st, err
}

// collectBlob deletes one blob if it is still unreferenced and untouched since cutoff. The row lock it holds
// across the object delete blocks any concurrent Commit of the same digest until the row is gone.
func (s *Store) collectBlob(ctx context.Context, digest string, cutoff time.Time) (freed int64, deleted bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var size int64
		err := tx.QueryRow(ctx, `SELECT size FROM blobs WHERE digest = $1 AND touched_at < $2 FOR UPDATE SKIP LOCKED`,
			digest, cutoff).Scan(&size)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // touched, locked by a commit, or already collected
		}
		if err != nil {
			return err
		}
		for _, check := range ReferenceChecks {
			var referenced bool
			if err := tx.QueryRow(ctx, "SELECT "+check, digest).Scan(&referenced); err != nil {
				return err
			}
			if referenced {
				return nil
			}
		}
		if err := s.storage.Delete(ctx, Key(digest)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM blobs WHERE digest = $1", digest); err != nil {
			return err
		}
		freed, deleted = size, true
		return nil
	})
	return freed, deleted, err
}

// collectOrphan deletes an object that has no blob row. Inserting a placeholder row takes the same lock a Commit
// takes: if a Commit of this digest is in progress the insert waits for it and then conflicts, and we keep the
// object; if no row exists we hold the lock while deleting, so a later Commit waits and then re-creates the object.
func (s *Store) collectOrphan(ctx context.Context, digest string, size int64) (deleted bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO blobs (digest, size, touched_at) VALUES ($1, $2, '-infinity')
			ON CONFLICT (digest) DO NOTHING`, digest, size)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil // a row exists: not an orphan
		}
		if err := s.storage.Delete(ctx, Key(digest)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM blobs WHERE digest = $1", digest); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}
