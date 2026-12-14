// SPDX-License-Identifier: Apache-2.0

package blob_test

import (
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // G501: the checksums under test
	"crypto/sha1" //nolint:gosec // G505: the checksums under test
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/storage"
)

func sums(b []byte) blob.Checksums {
	s1 := sha1.Sum(b) //nolint:gosec // G401: the checksums under test
	s5 := md5.Sum(b)  //nolint:gosec // G401: the checksums under test
	return blob.Checksums{SHA1: hex.EncodeToString(s1[:]), MD5: hex.EncodeToString(s5[:])}
}

func TestIngestRecordsChecksums(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	content := []byte("checksums at ingest")
	repo := addRepo(t, pool)
	put(t, s, pool, repo, "a.txt", content)

	got, err := s.Checksums(ctx, digest(content))
	if err != nil {
		t.Fatal(err)
	}
	if want := sums(content); got != want {
		t.Fatalf("checksums = %+v, want %+v", got, want)
	}
	u, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Discard(ctx)
	if want := sums(content); u.SHA1 != want.SHA1 || u.MD5 != want.MD5 {
		t.Fatalf("upload sums = %s %s, want %+v", u.SHA1, u.MD5, want)
	}
	if _, err := s.Checksums(ctx, digest([]byte("absent"))); !errors.Is(err, blob.ErrNotFound) {
		t.Fatalf("absent blob: err = %v, want ErrNotFound", err)
	}
}

// clearChecksums makes a blob look like one stored before migration 0021.
func clearChecksums(t *testing.T, pool *pgxpool.Pool, d string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), "UPDATE blobs SET sha1 = NULL, md5 = NULL WHERE digest = $1", d); err != nil {
		t.Fatal(err)
	}
}

func TestCommitFillsMissingChecksums(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	content := []byte("stored by an older release")
	repo := addRepo(t, pool)
	put(t, s, pool, repo, "a.txt", content)
	clearChecksums(t, pool, digest(content))

	put(t, s, pool, repo, "b.txt", content) // the same content again: the commit fills the gap
	got, err := s.Checksums(ctx, digest(content))
	if err != nil {
		t.Fatal(err)
	}
	if want := sums(content); got != want {
		t.Fatalf("checksums = %+v, want %+v", got, want)
	}
}

func TestChecksumColumnsRefuseNonHex(t *testing.T) {
	_, pool, _ := setup(t)
	ctx := context.Background()
	for _, q := range []string{
		"INSERT INTO blobs (digest, size, sha1) VALUES ('sha256:" + fmt.Sprintf("%064d", 1) + "', 0, 'XYZ')",
		"INSERT INTO blobs (digest, size, md5) VALUES ('sha256:" + fmt.Sprintf("%064d", 2) + "', 0, '0123')",
	} {
		if _, err := pool.Exec(ctx, q); err == nil {
			t.Errorf("%s: accepted", q)
		}
	}
}

func TestBackfillChecksums(t *testing.T) {
	s, pool, d := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	var contents [][]byte
	for i := range 5 {
		c := []byte(fmt.Sprintf("blob number %d", i))
		contents = append(contents, c)
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		clearChecksums(t, pool, digest(c))
	}
	empty := []byte{}
	put(t, s, pool, repo, "empty", empty)
	clearChecksums(t, pool, digest(empty))
	// One blob is corrupt in the store: it must not be given checksums of the wrong bytes.
	corrupt := []byte("this one is corrupted")
	put(t, s, pool, repo, "corrupt", corrupt)
	clearChecksums(t, pool, digest(corrupt))
	if _, err := d.Put(ctx, blob.Key(digest(corrupt)), bytes.NewReader([]byte("this one is CORRUPTED"))); err != nil {
		t.Fatal(err)
	}
	// One blob's object is gone.
	gone := []byte("this one is gone")
	put(t, s, pool, repo, "gone", gone)
	clearChecksums(t, pool, digest(gone))
	if err := d.Delete(ctx, blob.Key(digest(gone))); err != nil {
		t.Fatal(err)
	}

	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{BatchSize: 2}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Filled != 6 || st.Unreadable != 1 || st.Missing != 1 || !st.Done || st.Pending != 2 {
		t.Fatalf("stats = %+v, want 6 filled, 1 unreadable, 1 missing, done, 2 pending", st)
	}
	for _, c := range append(contents, empty) {
		got, err := s.Checksums(ctx, digest(c))
		if err != nil {
			t.Fatal(err)
		}
		if want := sums(c); got != want {
			t.Errorf("%q: checksums = %+v, want %+v", c, got, want)
		}
	}
	for _, c := range [][]byte{corrupt, gone} {
		if got, _ := s.Checksums(ctx, digest(c)); got != (blob.Checksums{}) {
			t.Errorf("%q: checksums = %+v, want none", c, got)
		}
	}
	failures := map[string]string{}
	rows, _ := pool.Query(ctx, "SELECT digest, reason FROM blob_checksum_failures")
	for rows.Next() {
		var dg, reason string
		if err := rows.Scan(&dg, &reason); err != nil {
			t.Fatal(err)
		}
		failures[dg] = reason
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{digest(corrupt): "unreadable", digest(gone): "missing"}; fmt.Sprint(failures) != fmt.Sprint(want) {
		t.Fatalf("failures = %v, want %v", failures, want)
	}

	if g := pendingGauge(t, pool); g != 2 {
		t.Errorf("stashyard_blob_checksums_pending = %v, want 2", g)
	}

	// A later run skips the blobs that failed: it reads nothing.
	st, err = s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Filled != 0 || st.Unreadable != 0 || st.Missing != 0 || !st.Done {
		t.Fatalf("second run = %+v, want nothing visited, done", st)
	}
}

// pendingGauge is the value of stashyard_blob_checksums_pending that a metrics collector reads, or -1 without one.
func pendingGauge(t *testing.T, pool *pgxpool.Pool) float64 {
	t.Helper()
	c := metrics.NewCollector(pool, discard)
	c.Refresh(context.Background())
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() == "stashyard_blob_checksums_pending" {
			return f.GetMetric()[0].GetGauge().GetValue()
		}
	}
	return -1
}

func TestBackfillChecksumsRetriesFailures(t *testing.T) {
	s, pool, d := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	c := []byte("restored later")
	put(t, s, pool, repo, "f", c)
	clearChecksums(t, pool, digest(c))
	if err := d.Delete(ctx, blob.Key(digest(c))); err != nil {
		t.Fatal(err)
	}
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); err != nil || st.Missing != 1 {
		t.Fatalf("first run = %+v, %v; want 1 missing", st, err)
	}
	// The object comes back (restored from a backup); within the retry interval the blob is still skipped.
	if _, err := d.Put(ctx, blob.Key(digest(c)), bytes.NewReader(c)); err != nil {
		t.Fatal(err)
	}
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); err != nil || st.Filled != 0 || st.Missing != 0 {
		t.Fatalf("run within the retry interval = %+v, %v; want nothing visited", st, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE blob_checksum_failures SET failed_at = now() - interval '8 days'"); err != nil {
		t.Fatal(err)
	}
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); err != nil || st.Filled != 0 || !st.Done {
		t.Fatalf("run resting after a finished pass = %+v, %v; want nothing filled, done", st, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE blob_checksum_state SET done_at = now() - interval '8 days'"); err != nil {
		t.Fatal(err)
	}
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard)
	if err != nil || st.Filled != 1 {
		t.Fatalf("run after the retry interval = %+v, %v; want 1 filled", st, err)
	}
	if got, _ := s.Checksums(ctx, digest(c)); got != sums(c) {
		t.Fatalf("checksums = %+v, want %+v", got, sums(c))
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM blob_checksum_failures").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d failures left (%v), want the filled blob's removed", n, err)
	}
}

// After a pass that found nothing left, runs rest: they do not walk every blob again until the rescan is due.
func TestBackfillChecksumsRestsAfterPass(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); err != nil || !st.Done {
		t.Fatalf("first pass = %+v, %v; want done", st, err)
	}
	// A node of the earlier release stores a blob without checksums.
	c := []byte("written by an older node")
	put(t, s, pool, repo, "f", c)
	clearChecksums(t, pool, digest(c))
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{Rescan: time.Hour}, discard); err != nil || st.Filled != 0 || !st.Done {
		t.Fatalf("run within the rescan interval = %+v, %v; want nothing filled, done", st, err)
	}
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{Rescan: time.Nanosecond}, discard); err != nil || st.Filled != 1 || !st.Done {
		t.Fatalf("run after the rescan interval = %+v, %v; want 1 filled, done", st, err)
	}
}

// badAheadOfGood stores five blobs whose objects are corrupt and, after them in digest order, one good blob, all
// without checksums, and returns the good one.
func badAheadOfGood(t *testing.T, s *blob.Store, pool *pgxpool.Pool, d storage.Driver) []byte {
	t.Helper()
	ctx := context.Background()
	repo := addRepo(t, pool)
	var contents [][]byte
	for i := range 6 {
		contents = append(contents, []byte(fmt.Sprintf("ordered %d", i)))
	}
	sort.Slice(contents, func(i, j int) bool { return digest(contents[i]) < digest(contents[j]) })
	for i, c := range contents {
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		clearChecksums(t, pool, digest(c))
		if i < 5 {
			if _, err := d.Put(ctx, blob.Key(digest(c)), bytes.NewReader([]byte("not the content"))); err != nil {
				t.Fatal(err)
			}
		}
	}
	return contents[5]
}

// Runs that each read only a few blobs get past blobs that cannot be read: by the skip of recorded failures, and by
// the cursor when failures are retried at once.
func TestBackfillChecksumsProgressPastFailures(t *testing.T) {
	for _, retry := range []time.Duration{0, time.Nanosecond} {
		t.Run(fmt.Sprint("retry ", retry), func(t *testing.T) {
			s, pool, d := setup(t)
			ctx := context.Background()
			good := badAheadOfGood(t, s, pool, d)
			var filled []int
			for range 3 {
				st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{MaxBlobs: 2, BatchSize: 1, Retry: retry}, discard)
				if err != nil {
					t.Fatal(err)
				}
				filled = append(filled, st.Filled)
			}
			if fmt.Sprint(filled) != "[0 0 1]" {
				t.Fatalf("filled per run = %v, want [0 0 1]", filled)
			}
			if got, _ := s.Checksums(ctx, digest(good)); got != sums(good) {
				t.Fatalf("good blob: checksums = %+v, want %+v", got, sums(good))
			}
		})
	}
}

// A run starting from a saved cursor wraps around to the blobs before it.
func TestBackfillChecksumsWrapsAround(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	var contents [][]byte
	for i := range 3 {
		c := []byte(fmt.Sprintf("wrap %d", i))
		contents = append(contents, c)
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		clearChecksums(t, pool, digest(c))
	}
	if _, err := pool.Exec(ctx, "UPDATE blob_checksum_state SET cursor = 'sha256:8'"); err != nil {
		t.Fatal(err)
	}
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard)
	if err != nil || st.Filled != 3 || !st.Done {
		t.Fatalf("stats = %+v, %v; want 3 filled, done", st, err)
	}
	for _, c := range contents {
		if got, _ := s.Checksums(ctx, digest(c)); got != sums(c) {
			t.Errorf("%q: checksums = %+v, want %+v", c, got, sums(c))
		}
	}
	var cursor string
	if err := pool.QueryRow(ctx, "SELECT cursor FROM blob_checksum_state").Scan(&cursor); err != nil || cursor != "" {
		t.Fatalf("cursor after a finished pass = %q (%v), want it reset", cursor, err)
	}
}

func TestBackfillChecksumsBudgetResumes(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	for i := range 5 {
		c := []byte(fmt.Sprintf("resumable %d", i))
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		clearChecksums(t, pool, digest(c))
	}
	// A budget spent before the run starts reading still lets it read one blob: every run progresses, and only by
	// one blob past its budget.
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{Budget: time.Nanosecond, BatchSize: 2}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Filled != 1 || st.Done || st.Pending != 4 {
		t.Fatalf("a run without budget = %+v, want its first blob filled, 4 pending, not done", st)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st2, err := s.BackfillChecksums(cctx, blob.BackfillOptions{}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Filled != 4 || !st2.Done || st2.Pending != 0 {
		t.Fatalf("second run = %+v, want 4 filled, done, none pending", st2)
	}
}

// One run at a time: a run that finds the lock held does nothing, and leaves the saved cursor alone.
func TestBackfillChecksumsBusy(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	c := []byte("locked out")
	put(t, s, pool, repo, "f", c)
	clearChecksums(t, pool, digest(c))
	if _, err := pool.Exec(ctx, "UPDATE blob_checksum_state SET cursor = 'sha256:0'"); err != nil {
		t.Fatal(err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", blob.ChecksumsLockKey); err != nil {
		t.Fatal(err)
	}
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard)
	if err != nil || !st.Busy || st.Filled != 0 {
		t.Fatalf("run while another holds the lock = %+v, %v; want busy, nothing filled", st, err)
	}
	var cursor string
	if err := pool.QueryRow(ctx, "SELECT cursor FROM blob_checksum_state").Scan(&cursor); err != nil || cursor != "sha256:0" {
		t.Fatalf("cursor = %q (%v), want it untouched", cursor, err)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", blob.ChecksumsLockKey); err != nil {
		t.Fatal(err)
	}
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); err != nil || st.Busy || st.Filled != 1 {
		t.Fatalf("run after the lock is free = %+v, %v; want 1 filled", st, err)
	}
}

// A run that loses its lock (its connection dropped, so another run may have started) cannot save its cursor over
// what a later run saved: the save goes over the lock's connection, which is gone.
func TestBackfillChecksumsLostLockKeepsCursor(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	for i := range 4 {
		c := bytes.Repeat([]byte{byte('a' + i)}, 100)
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		clearChecksums(t, pool, digest(c))
	}
	type result struct {
		st  blob.BackfillStats
		err error
	}
	done := make(chan result, 1)
	go func() {
		// 400 bytes at 100 B/s: about 3 s, time enough to drop its lock's connection meanwhile.
		st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{BytesPerSecond: 100, BatchSize: 1}, discard)
		done <- result{st, err}
	}()
	var pid int
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := pool.QueryRow(ctx, `SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
			AND (classid::bigint << 32 | objid::bigint) = $1`, blob.ChecksumsLockKey).Scan(&pid)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) || time.Now().After(deadline) {
			t.Fatalf("the run's lock: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := pool.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
		t.Fatal(err)
	}
	// A later run, which got the lock once it was released, saved its cursor.
	const later = "sha256:later"
	if _, err := pool.Exec(ctx, "UPDATE blob_checksum_state SET cursor = $1", later); err != nil {
		t.Fatal(err)
	}
	r := <-done
	t.Logf("the run that lost its lock: %+v, %v", r.st, r.err)
	var cursor string
	if err := pool.QueryRow(ctx, "SELECT cursor FROM blob_checksum_state").Scan(&cursor); err != nil || cursor != later {
		t.Fatalf("cursor = %q (%v), want the later run's %q kept", cursor, err, later)
	}
}

// The estimate counts the blobs still without checksums after the cursor, whatever the table statistics say (a
// table never analysed reports -1 rows).
func TestBackfillChecksumsPendingEstimate(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	for i := range 6 {
		c := []byte(fmt.Sprintf("estimated %d", i))
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		if i < 4 {
			clearChecksums(t, pool, digest(c)) // two keep theirs: uploaded after the upgrade
		}
	}
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{MaxBlobs: 1}, discard)
	if err != nil || st.Filled != 1 || st.Pending != 3 {
		t.Fatalf("stats = %+v, %v; want 1 filled, 3 pending", st, err)
	}
	if g := pendingGauge(t, pool); g != 3 {
		t.Errorf("stashyard_blob_checksums_pending = %v, want 3", g)
	}
}

// Past its window, the estimate scales what it counted to the rest of the table, once the table has statistics;
// before, it reports the window's count, a lower bound.
func TestBackfillChecksumsPendingExtrapolated(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	for i := range 8 {
		c := []byte(fmt.Sprintf("extrapolated %d", i))
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		clearChecksums(t, pool, digest(c))
	}
	defer blob.SetPendingWindow(2)()
	// A table never analysed has no statistics: reltuples -1, as a new install has until autovacuum or ANALYZE
	// gets to it. Set so (the tests' database user is a superuser), in case autovacuum already did.
	if _, err := pool.Exec(ctx, "UPDATE pg_class SET reltuples = -1 WHERE oid = 'blobs'::regclass"); err != nil {
		t.Fatal(err)
	}
	var reltuples float64
	if err := pool.QueryRow(ctx, "SELECT reltuples FROM pg_class WHERE oid = 'blobs'::regclass").Scan(&reltuples); err != nil || reltuples != -1 {
		t.Fatalf("reltuples = %v (%v), want -1", reltuples, err)
	}
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{MaxBlobs: 1}, discard)
	if err != nil {
		t.Fatal(err)
	}
	// The cursor is now past one blob: of the 7 after it, the window sees 2, all pending, and without statistics
	// that is the estimate, a lower bound.
	if st.Pending != 2 {
		t.Errorf("without statistics: pending = %d, want the window's 2", st.Pending)
	}
	if _, err := pool.Exec(ctx, "ANALYZE blobs"); err != nil {
		t.Fatal(err)
	}
	st, err = s.BackfillChecksums(ctx, blob.BackfillOptions{MaxBlobs: 1}, discard)
	if err != nil {
		t.Fatal(err)
	}
	// 8 rows, and 6 after the cursor still without checksums: scaled from the window, about 8 times the share of
	// the digest space after the cursor. Not exact, but far above the window's 2.
	if st.Pending <= 2 || st.Pending > 8 {
		t.Errorf("with statistics: pending = %d, want an extrapolation above the window's 2 and at most 8", st.Pending)
	}
}

// A blob the backfill could not read that is uploaded again gets its checksums then: it is no longer pending, and
// the next pass forgets its failure.
func TestBackfillChecksumsReuploadClearsPending(t *testing.T) {
	s, pool, d := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	c := []byte("lost, then uploaded again")
	put(t, s, pool, repo, "f", c)
	clearChecksums(t, pool, digest(c))
	if err := d.Delete(ctx, blob.Key(digest(c))); err != nil {
		t.Fatal(err)
	}
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); err != nil || st.Missing != 1 || !st.Done {
		t.Fatalf("first pass = %+v, %v; want 1 missing, done", st, err)
	}
	if g := pendingGauge(t, pool); g != 1 {
		t.Fatalf("stashyard_blob_checksums_pending = %v before the upload, want 1", g)
	}
	put(t, s, pool, repo, "again", c)
	if got, _ := s.Checksums(ctx, digest(c)); got != sums(c) {
		t.Fatalf("checksums after the upload = %+v, want %+v", got, sums(c))
	}
	if g := pendingGauge(t, pool); g != 0 {
		t.Fatalf("stashyard_blob_checksums_pending = %v after the upload, want 0", g)
	}
	if _, err := pool.Exec(ctx, "UPDATE blob_checksum_state SET done_at = now() - interval '8 days'"); err != nil {
		t.Fatal(err)
	}
	if st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); err != nil || !st.Done || st.Pending != 0 {
		t.Fatalf("next pass = %+v, %v; want done, none pending", st, err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM blob_checksum_failures").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d failures left (%v), want the uploaded blob's forgotten", n, err)
	}
}

func TestBackfillChecksumsPaced(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	c := bytes.Repeat([]byte("p"), 300)
	put(t, s, pool, repo, "f", c)
	clearChecksums(t, pool, digest(c))
	start := time.Now()
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{BytesPerSecond: 1000}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Filled != 1 || st.Bytes != 300 {
		t.Fatalf("stats = %+v, want 1 filled, 300 bytes", st)
	}
	if took := time.Since(start); took < 250*time.Millisecond {
		t.Fatalf("300 bytes at 1000 B/s took %s, want at least 0.3 s", took)
	}
}

// Probing for an object that is gone counts against the rate too: a store of lost objects is not hammered.
func TestBackfillChecksumsPacesMissing(t *testing.T) {
	s, pool, d := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	for i := range 3 {
		c := bytes.Repeat([]byte{byte('a' + i)}, 200)
		put(t, s, pool, repo, fmt.Sprint(i), c)
		clearChecksums(t, pool, digest(c))
		if err := d.Delete(ctx, blob.Key(digest(c))); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{BytesPerSecond: 1000}, discard)
	if err != nil || st.Missing != 3 {
		t.Fatalf("stats = %+v, %v; want 3 missing", st, err)
	}
	if took := time.Since(start); took < 500*time.Millisecond {
		t.Fatalf("3 probes of 200-byte blobs at 1000 B/s took %s, want at least 0.6 s", took)
	}
}

func TestBackfillChecksumsCancelled(t *testing.T) {
	s, pool, _ := setup(t)
	repo := addRepo(t, pool)
	c := []byte("cancelled")
	put(t, s, pool, repo, "f", c)
	clearChecksums(t, pool, digest(c))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
