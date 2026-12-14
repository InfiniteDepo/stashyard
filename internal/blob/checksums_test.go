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
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blob"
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
	if st.Filled != 6 || st.Errors != 1 || st.Missing != 1 || !st.Done {
		t.Fatalf("stats = %+v, want 6 filled, 1 error, 1 missing, done", st)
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

	// A later run finds only the unreadable ones and fills nothing.
	st, err = s.BackfillChecksums(ctx, blob.BackfillOptions{}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Filled != 0 || !st.Done {
		t.Fatalf("second run = %+v, want nothing filled, done", st)
	}
}

func TestBackfillChecksumsBudgetResumes(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	for i := range 3 {
		c := []byte(fmt.Sprintf("resumable %d", i))
		put(t, s, pool, repo, fmt.Sprintf("f%d", i), c)
		clearChecksums(t, pool, digest(c))
	}
	// A spent budget stops the run before it reads anything; the next run picks up every blob.
	st, err := s.BackfillChecksums(ctx, blob.BackfillOptions{Budget: time.Nanosecond}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Filled != 0 || st.Done {
		t.Fatalf("a run without budget = %+v, want nothing filled, not done", st)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st2, err := s.BackfillChecksums(cctx, blob.BackfillOptions{}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Filled != 3 || !st2.Done {
		t.Fatalf("second run = %+v, want 3 filled, done", st2)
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
