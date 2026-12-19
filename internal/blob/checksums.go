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
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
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

// DigestsBySHA1 returns the digests of the blobs with these SHA-1s (lower-case hex), each with its SHA-1, in one
// query on the blobs_sha1 index. A blob whose SHA-1 is not known yet (BackfillChecksums) is not found.
func (s *Store) DigestsBySHA1(ctx context.Context, sha1s []string) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, "SELECT digest, sha1 FROM blobs WHERE sha1 = ANY($1)", sha1s)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var digest, sha1 string
	_, err = pgx.ForEachRow(rows, []any{&digest, &sha1}, func() error {
		out[digest] = sha1
		return nil
	})
	return out, err
}

// DefaultChecksumRetry is how long a blob the backfill could not read is skipped before it is tried again, and how
// long after a finished pass the backfill looks again.
const DefaultChecksumRetry = 7 * 24 * time.Hour

// probeCost is what opening a blob costs against the backfill's read rate, whether or not the object is there: each
// open is an object store request even when it reads nothing.
const probeCost = 64 << 10

// BackfillOptions bounds one BackfillChecksums run.
type BackfillOptions struct {
	// Budget is how long the run may read; it stops after the blob it is reading when the budget is spent, but
	// never before it has read one blob, so every run makes progress however short the budget.
	Budget time.Duration
	// BytesPerSecond caps the read rate, so a backfill does not compete with clients for the object store. Zero
	// means no cap.
	BytesPerSecond int64
	// BatchSize is how many blobs are selected per query. Zero means 100.
	BatchSize int
	// Retry is how long a blob that could not be read is skipped. Zero means DefaultChecksumRetry.
	Retry time.Duration
	// Rescan is how long after a pass that found nothing left runs do nothing. A pass walks the primary key of
	// every blob (about half a second per million blobs), so it is not repeated at every scheduled run; it finds
	// blobs written meanwhile by nodes of an earlier release, and the failures due for a retry. Zero means
	// DefaultChecksumRetry.
	Rescan time.Duration
	// MaxBlobs stops the run after visiting this many blobs. Zero means no limit.
	MaxBlobs int
}

// BackfillStats reports a BackfillChecksums run.
type BackfillStats struct {
	// Busy is set when another run held the lock: this one did nothing.
	Busy   bool
	Filled int
	// Missing counts blobs whose object was gone (collected since they were selected, or lost).
	Missing int
	// Unreadable counts blobs that could not be read or failed verification.
	Unreadable   int
	Bytes        int64
	LastErrorMsg string
	// Done is set when the run went round every blob and found none left to fill, apart from those skipped after
	// failing.
	Done bool
	// Pending estimates the blobs still without checksums when the run ended; see the pending_estimate column.
	Pending int64
}

// BackfillChecksums computes the SHA-1 and MD5 of blobs that have none, reading each through the verifying reader:
// content that does not match its sha256 is never given checksums. Blobs are visited in digest order from the cursor
// the previous run left (blob_checksum_state), wrapping around at the end, so every run makes progress however
// many blobs fail. A blob that cannot be read is recorded in blob_checksum_failures and skipped until opts.Retry has
// passed. Once a pass finds nothing left, runs do nothing until opts.Rescan has passed. Only this job and Commit write the columns, and both only fill a NULL, with the same values.
//
// One run at a time in the cluster: a run holds an advisory lock (another run returns at once with Busy set), and
// saves its cursor on the lock's connection, so a run that lost the lock (its connection dropped) can never move the
// cursor back over what a later run did.
func (s *Store) BackfillChecksums(ctx context.Context, opts BackfillOptions, log *slog.Logger) (BackfillStats, error) {
	var st BackfillStats
	acquired, err := db.TryLock(ctx, s.pool, ChecksumsLockKey, func(ctx context.Context, conn *pgxpool.Conn) error {
		var err error
		st, err = s.backfill(ctx, conn, opts, log)
		return err
	})
	st.Busy = !acquired && err == nil
	return st, err
}

// ChecksumsLockKey is the advisory lock a BackfillChecksums run holds.
var ChecksumsLockKey = db.LockKey("blob-checksums")

// pendingWindow is how many blobs after the cursor the pending estimate reads, so that it stays cheap on a large
// store.
var pendingWindow int64 = 10_000

func (s *Store) backfill(ctx context.Context, conn *pgxpool.Conn, opts BackfillOptions, log *slog.Logger) (st BackfillStats, _ error) {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 100
	}
	if opts.Retry <= 0 {
		opts.Retry = DefaultChecksumRetry
	}
	if opts.Rescan <= 0 {
		opts.Rescan = DefaultChecksumRetry
	}
	start := time.Now()
	pace := newPacer(opts.BytesPerSecond)
	visited := 0
	var cursor string
	var resting bool
	var pending *int64
	if err := conn.QueryRow(ctx, `SELECT cursor, coalesce(done_at > now() - make_interval(secs => $1), false),
		pending_estimate FROM blob_checksum_state`, opts.Rescan.Seconds()).Scan(&cursor, &resting, &pending); err != nil {
		return st, fmt.Errorf("read the checksum backfill cursor: %w", err)
	}
	if resting {
		// The last pass found nothing left, recently: nothing to do until a new pass is due.
		st.Done = true
		if pending != nil {
			st.Pending = *pending
		}
		return st, nil
	}
	wrapped := cursor == ""
	defer func() {
		// Save where the run got to and its estimate, also when it stops early; a new context, as ctx may be done.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		st.Pending = s.estimatePending(sctx, cursor, st.Done)
		if st.Done {
			// Failures whose blob got its checksums since (the content uploaded again) are no longer pending.
			if _, err := conn.Exec(sctx, `DELETE FROM blob_checksum_failures f USING blobs b
				WHERE f.digest = b.digest AND b.sha1 IS NOT NULL AND b.md5 IS NOT NULL`); err != nil {
				log.Warn("blob checksums: prune failures", "err", err)
			}
		}
		// On the lock's connection: if the lock was lost with it, this fails rather than overwrite a later run's.
		if _, err := conn.Exec(sctx, `UPDATE blob_checksum_state SET cursor = $1, pending_estimate = nullif($2, -1),
			estimated_at = now(), done_at = CASE WHEN $3 THEN now() END`, cursor, st.Pending, st.Done); err != nil {
			log.Warn("blob checksums: save the cursor", "err", err)
		}
	}()
	for {
		rows, err := s.pool.Query(ctx, `SELECT b.digest, b.size FROM blobs b
			WHERE (b.sha1 IS NULL OR b.md5 IS NULL) AND b.digest > $1
			AND NOT EXISTS (SELECT 1 FROM blob_checksum_failures f
				WHERE f.digest = b.digest AND f.failed_at > now() - make_interval(secs => $3))
			ORDER BY b.digest LIMIT $2`, cursor, opts.BatchSize, opts.Retry.Seconds())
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
			if wrapped {
				st.Done = true
				cursor = ""
				return st, nil
			}
			// The end of the digest space: go round once more from the start, for blobs before where this run began.
			cursor, wrapped = "", true
			continue
		}
		for _, it := range batch {
			if err := ctx.Err(); err != nil {
				return st, err
			}
			if opts.Budget > 0 && visited > 0 && time.Since(start) >= opts.Budget || opts.MaxBlobs > 0 && visited >= opts.MaxBlobs {
				return st, nil
			}
			visited++
			c, n, err := s.hashBlob(ctx, it.digest, it.size, pace)
			st.Bytes += n
			if ctx.Err() != nil {
				return st, ctx.Err()
			}
			cursor = it.digest
			if err != nil {
				reason := "unreadable"
				if errors.Is(err, ErrNotFound) {
					reason = "missing"
					st.Missing++
				} else {
					st.Unreadable++
					st.LastErrorMsg = err.Error()
					log.Warn("blob checksums: cannot read blob", "digest", it.digest, "err", err)
				}
				if err := s.recordChecksumFailure(ctx, it.digest, reason); err != nil {
					return st, err
				}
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
			if _, err := s.pool.Exec(ctx, "DELETE FROM blob_checksum_failures WHERE digest = $1", it.digest); err != nil {
				return st, err
			}
		}
	}
}

// recordChecksumFailure notes that a blob could not be read, so later runs skip it until the retry interval passed.
// A blob deleted meanwhile (garbage collection) needs no note.
func (s *Store) recordChecksumFailure(ctx context.Context, digest, reason string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO blob_checksum_failures (digest, reason) VALUES ($1, $2)
		ON CONFLICT (digest) DO UPDATE SET failed_at = now(), reason = excluded.reason,
			attempts = blob_checksum_failures.attempts + 1`, digest, reason)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" { // foreign_key_violation: the blob is gone
		return nil
	}
	return err
}

// FailedPendingQuery counts the blobs the backfill could not read that still have no checksums (one uploaded again
// since has them).
const FailedPendingQuery = `SELECT count(*) FROM blob_checksum_failures f JOIN blobs b ON b.digest = f.digest
	WHERE b.sha1 IS NULL OR b.md5 IS NULL`

// estimatePending estimates the blobs still without checksums: those that failed and still have none, and, unless
// the pass is done, those after the cursor that have none and have not failed. Those are counted exactly in the
// next pendingWindow blobs after the cursor (a bounded walk of the primary key); past the window, the count is
// extrapolated to the rest of the digest space from the table's row estimate (sha256 digests are uniform), or left
// as the window's count, a lower bound, while the table has no statistics (reltuples -1, never analysed). Blobs
// before the cursor written meanwhile by nodes of an earlier release are left out. -1 when it cannot tell.
func (s *Store) estimatePending(ctx context.Context, cursor string, done bool) int64 {
	var failed int64
	if err := s.pool.QueryRow(ctx, FailedPendingQuery).Scan(&failed); err != nil {
		return -1
	}
	if done {
		return failed
	}
	var pending, scanned int64
	var rows float64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE (w.sha1 IS NULL OR w.md5 IS NULL)
			AND NOT EXISTS (SELECT 1 FROM blob_checksum_failures f WHERE f.digest = w.digest)), count(*),
			(SELECT reltuples FROM pg_class WHERE oid = 'blobs'::regclass)
		FROM (SELECT digest, sha1, md5 FROM blobs WHERE digest > $1 ORDER BY digest LIMIT $2) w`,
		cursor, pendingWindow).Scan(&pending, &scanned, &rows); err != nil {
		return -1
	}
	if scanned == pendingWindow && rows >= 0 {
		// The window did not reach the end: scale its share of blobs without checksums to all after the cursor.
		after := rows * remainingFraction(cursor)
		pending = max(pending, int64(float64(pending)/float64(scanned)*after))
	}
	return failed + pending
}

// remainingFraction is the share of the sha256 digest space after cursor ("sha256:<hex>"; empty for the start).
func remainingFraction(cursor string) float64 {
	const prefix = len("sha256:")
	if len(cursor) < prefix+8 {
		return 1
	}
	v, err := strconv.ParseUint(cursor[prefix:prefix+8], 16, 32)
	if err != nil {
		return 1
	}
	return 1 - float64(v+1)/float64(1<<32)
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
	// Opening is a request to the object store whether or not the object is there, so it is paid for before: the
	// first bytes of the blob, up to probeCost, which its read then does not pay again.
	prepaid := min(size, probeCost)
	if err := pace.wait(ctx, prepaid); err != nil {
		return Checksums{}, 0, err
	}
	rc, err := s.open(ctx, digest, size, 0, -1, false)
	if err != nil {
		return Checksums{}, 0, err
	}
	defer rc.Close()
	n, err := io.Copy(io.MultiWriter(h1, h5), &pacedReader{ctx: ctx, r: rc, p: pace, prepaid: prepaid})
	if err != nil {
		return Checksums{}, n, err
	}
	return Checksums{SHA1: hex.EncodeToString(h1.Sum(nil)), MD5: hex.EncodeToString(h5.Sum(nil))}, n, nil
}

// pacer is a token bucket: rate tokens (bytes) per second, holding at most one second's worth, so time spent idle
// (between blobs, in queries) never turns into a burst above the rate. It starts empty.
type pacer struct {
	rate   float64
	tokens float64
	last   time.Time
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration) error
}

func newPacer(rate int64) *pacer {
	return &pacer{rate: float64(rate), now: time.Now, sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// wait takes n tokens, sleeping until the bucket has refilled enough, or ctx ends.
func (p *pacer) wait(ctx context.Context, n int64) error {
	if p.rate <= 0 || n <= 0 {
		return nil
	}
	now := p.now()
	if !p.last.IsZero() {
		p.tokens = min(p.rate, p.tokens+now.Sub(p.last).Seconds()*p.rate)
	}
	p.last = now
	p.tokens -= float64(n)
	if p.tokens >= 0 {
		return nil
	}
	return p.sleep(ctx, time.Duration(-p.tokens/p.rate*float64(time.Second)))
}

type pacedReader struct {
	ctx     context.Context //nolint:containedctx // the reader's lifetime is one call of hashBlob
	r       io.Reader
	p       *pacer
	prepaid int64 // bytes already paid for
}

func (r *pacedReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	owed := int64(n)
	if r.prepaid > 0 {
		paid := min(r.prepaid, owed)
		r.prepaid -= paid
		owed -= paid
	}
	if werr := r.p.wait(r.ctx, owed); werr != nil && err == nil {
		err = werr
	}
	return n, err
}
