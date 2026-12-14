// SPDX-License-Identifier: Apache-2.0

package blob

import (
	"context"
	"crypto/md5"  //nolint:gosec // G501: MD5 is reported to clients (ADR 0020), never used to identify content.
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is reported to clients (ADR 0020), never used to identify content.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

// Checksums are the SHA-1 and MD5 of a blob, in hex. They are empty until known: blobs stored before migration 0021
// get them from BackfillChecksums.
type Checksums struct {
	SHA1 string `json:"sha1,omitempty"`
	MD5  string `json:"md5,omitempty"`
}

// Checksums returns the SHA-1 and MD5 recorded for a blob, or ErrNotFound if there is no such blob.
func (s *Store) Checksums(ctx context.Context, digest string) (Checksums, error) {
	var c Checksums
	err := s.pool.QueryRow(ctx, "SELECT coalesce(sha1, ''), coalesce(md5, '') FROM blobs WHERE digest = $1",
		digest).Scan(&c.SHA1, &c.MD5)
	if errors.Is(err, pgx.ErrNoRows) {
		return Checksums{}, fmt.Errorf("%w: %s", ErrNotFound, digest)
	}
	return c, err
}

// BackfillOptions bounds one BackfillChecksums run.
type BackfillOptions struct {
	// Budget is how long the run may read; it stops after the blob it is reading when the budget is spent.
	Budget time.Duration
	// BytesPerSecond caps the read rate, so a backfill does not compete with clients for the object store. Zero
	// means no cap.
	BytesPerSecond int64
	// BatchSize is how many blobs are selected per query. Zero means 100.
	BatchSize int
}

// BackfillStats reports a BackfillChecksums run.
type BackfillStats struct {
	Filled int
	// Missing counts blobs whose object was gone (collected since they were selected, or lost).
	Missing int
	// Errors counts blobs that could not be read or failed verification; they are left without checksums.
	Errors       int
	Bytes        int64
	LastErrorMsg string
	// Done is set when no blob is left without checksums, apart from those that failed in this run.
	Done bool
}

// BackfillChecksums computes the SHA-1 and MD5 of blobs that have none, reading each through the verifying reader:
// content that does not match its sha256 is never given checksums. Blobs are visited in digest order, so a run that
// stops (budget, cancellation, a node going away) is resumed by the next from the blobs still without them. Only
// this job and Commit write the columns, and both only fill a NULL, with the same values.
func (s *Store) BackfillChecksums(ctx context.Context, opts BackfillOptions, log *slog.Logger) (BackfillStats, error) {
	var st BackfillStats
	if opts.BatchSize <= 0 {
		opts.BatchSize = 100
	}
	start := time.Now()
	pace := &pacer{rate: opts.BytesPerSecond, start: start}
	after := ""
	for {
		rows, err := s.pool.Query(ctx, `SELECT digest, size FROM blobs WHERE (sha1 IS NULL OR md5 IS NULL) AND digest > $1
			ORDER BY digest LIMIT $2`, after, opts.BatchSize)
		if err != nil {
			return st, err
		}
		type item struct {
			digest string
			size   int64
		}
		batch, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (item, error) {
			var it item
			return it, r.Scan(&it.digest, &it.size)
		})
		if err != nil {
			return st, err
		}
		if len(batch) == 0 {
			st.Done = true
			return st, nil
		}
		for _, it := range batch {
			if err := ctx.Err(); err != nil {
				return st, err
			}
			if opts.Budget > 0 && time.Since(start) >= opts.Budget {
				return st, nil
			}
			after = it.digest
			c, n, err := s.hashBlob(ctx, it.digest, it.size, pace)
			st.Bytes += n
			switch {
			case errors.Is(err, ErrNotFound):
				st.Missing++
				continue
			case ctx.Err() != nil:
				return st, ctx.Err()
			case err != nil:
				st.Errors++
				st.LastErrorMsg = err.Error()
				log.Warn("blob checksums: cannot read blob", "digest", it.digest, "err", err)
				continue
			}
			tag, err := s.pool.Exec(ctx, `UPDATE blobs SET sha1 = coalesce(sha1, $2), md5 = coalesce(md5, $3)
				WHERE digest = $1`, it.digest, c.SHA1, c.MD5)
			if err != nil {
				return st, err
			}
			if tag.RowsAffected() > 0 {
				st.Filled++
			}
		}
	}
}

// hashBlob reads a whole blob through the verifying reader and returns its SHA-1 and MD5 and the bytes read.
func (s *Store) hashBlob(ctx context.Context, digest string, size int64, pace *pacer) (Checksums, int64, error) {
	h1, h5 := sha1.New(), md5.New() //nolint:gosec // G401: reported checksums, see the imports
	if size == 0 {
		// An empty blob may have no object (StreamArtifact never opens one); its digests need no read.
		if digest != digestOf(sha256.New()) {
			return Checksums{}, 0, fmt.Errorf("blob %s: size 0 but not the empty digest", digest)
		}
		return Checksums{SHA1: hex.EncodeToString(h1.Sum(nil)), MD5: hex.EncodeToString(h5.Sum(nil))}, 0, nil
	}
	rc, err := s.open(ctx, digest, size, 0, -1, false)
	if err != nil {
		return Checksums{}, 0, err
	}
	defer rc.Close()
	n, err := io.Copy(io.MultiWriter(h1, h5), &pacedReader{ctx: ctx, r: rc, p: pace})
	if err != nil {
		return Checksums{}, n, err
	}
	return Checksums{SHA1: hex.EncodeToString(h1.Sum(nil)), MD5: hex.EncodeToString(h5.Sum(nil))}, n, nil
}

// pacer keeps the bytes read since start at or below rate per second.
type pacer struct {
	rate  int64
	start time.Time
	n     int64
}

// wait sleeps until n more bytes are within the rate, or ctx ends.
func (p *pacer) wait(ctx context.Context, n int) error {
	if p.rate <= 0 {
		return nil
	}
	p.n += int64(n)
	due := p.start.Add(time.Duration(float64(p.n) / float64(p.rate) * float64(time.Second)))
	d := time.Until(due)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type pacedReader struct {
	ctx context.Context //nolint:containedctx // the reader's lifetime is one call of hashBlob
	r   io.Reader
	p   *pacer
}

func (r *pacedReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if werr := r.p.wait(r.ctx, n); werr != nil && err == nil {
		err = werr
	}
	return n, err
}
