// SPDX-License-Identifier: Apache-2.0

package blob_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/blobcache"
)

func TestUploadSessions(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo, other := addRepo(t, pool), addRepo(t, pool)

	sess, err := s.StartSession(ctx, repo, "team/app")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Scope != "team/app" || sess.Size != 0 || len(sess.Parts) != 0 {
		t.Fatalf("new session = %+v", sess)
	}
	if _, err := s.Session(ctx, other, sess.ID); !errors.Is(err, blob.ErrSessionNotFound) {
		t.Errorf("session from another repository: %v", err)
	}

	content := []byte(strings.Repeat("0123456789", 30))
	if sess, err = s.AppendChunk(ctx, repo, sess.ID, 0, bytes.NewReader(content[:100]), 0); err != nil || sess.Size != 100 {
		t.Fatalf("chunk 1 = %+v %v", sess, err)
	}
	// A chunk at the wrong offset is refused and reports the current state.
	cur, err := s.AppendChunk(ctx, repo, sess.ID, 50, bytes.NewReader(content[100:]), 0)
	if !errors.Is(err, blob.ErrBadOffset) || cur.Size != 100 {
		t.Errorf("bad offset = %+v %v", cur, err)
	}
	// An empty chunk changes nothing; offset -1 appends wherever the upload ends.
	if sess, err = s.AppendChunk(ctx, repo, sess.ID, 100, bytes.NewReader(nil), 0); err != nil || len(sess.Parts) != 1 {
		t.Errorf("empty chunk = %+v %v", sess, err)
	}
	if sess, err = s.AppendChunk(ctx, repo, sess.ID, -1, bytes.NewReader(content[100:200]), 0); err != nil || sess.Size != 200 {
		t.Fatalf("chunk 2 = %+v %v", sess, err)
	}
	// The size cap counts the whole session.
	if _, err := s.AppendChunk(ctx, repo, sess.ID, 200, bytes.NewReader(content[200:]), 250); !errors.Is(err, blob.ErrTooLarge) {
		t.Errorf("over the cap: %v", err)
	}
	if sess, err = s.AppendChunk(ctx, repo, sess.ID, 200, bytes.NewReader(content[200:]), 300); err != nil || len(sess.Parts) != 3 {
		t.Fatalf("chunk 3 = %+v %v", sess, err)
	}

	// Garbage collection keeps the parts while the session lists them.
	if _, err := s.GC(ctx, everything, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for _, p := range sess.Parts {
		if _, err := s.Open(ctx, p.Digest, p.Size, 0, -1); err != nil {
			t.Errorf("part %s collected: %v", p.Digest, err)
		}
	}

	// Finishing checks the digest, and the parts stream in order into one blob. They are read once, so a disk
	// cache never takes them.
	cache, err := blobcache.Open(t.TempDir(), 1<<20, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cache.Close() })
	s.SetCache(cache)
	defer func() {
		for _, p := range sess.Parts {
			if rc, ok := cache.Get(p.Digest, p.Size, 0, -1); ok {
				_ = rc.Close()
				t.Errorf("part %s was cached", p.Digest)
			}
		}
	}()
	if _, err := s.FinishSession(ctx, sess, blob.Expect{Digest: digest([]byte("other")), Size: -1}); !errors.Is(err, blob.ErrDigestMismatch) {
		t.Errorf("wrong digest: %v", err)
	}
	u, err := s.FinishSession(ctx, sess, blob.Expect{Digest: digest(content), Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.Commit(ctx, tx, u) }); err != nil {
		t.Fatal(err)
	}
	if got := read(t, s, digest(content), int64(len(content))); !bytes.Equal(got, content) {
		t.Error("assembled content differs")
	}
	if err := s.DeleteSession(ctx, repo, sess.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSession(ctx, repo, sess.ID); !errors.Is(err, blob.ErrSessionNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := s.AppendChunk(ctx, repo, sess.ID, -1, bytes.NewReader(content), 0); !errors.Is(err, blob.ErrSessionNotFound) {
		t.Errorf("append to a deleted session: %v", err)
	}

	// One chunk with the expected digest already is the blob.
	one, _ := s.StartSession(ctx, repo, "team/app")
	if one, err = s.AppendChunk(ctx, repo, one.ID, 0, bytes.NewReader([]byte("single")), 0); err != nil {
		t.Fatal(err)
	}
	if u, err := s.FinishSession(ctx, one, blob.Expect{Digest: digest([]byte("single")), Size: -1}); err != nil || u.Digest != digest([]byte("single")) || u.Size != 6 {
		t.Errorf("single part = %+v %v", u, err)
	} else if want := sums([]byte("single")); u.SHA1 != want.SHA1 || u.MD5 != want.MD5 {
		t.Errorf("single part checksums = %s %s, want %+v", u.SHA1, u.MD5, want)
	}

	// Idle sessions expire, and starting a session removes them.
	if _, err := pool.Exec(ctx, "UPDATE upload_sessions SET updated_at = now() - interval '13 hours' WHERE id = $1", one.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, repo, one.ID); !errors.Is(err, blob.ErrSessionNotFound) {
		t.Errorf("expired session: %v", err)
	}
	if _, err := s.StartSession(ctx, repo, "x"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM upload_sessions WHERE id = $1", one.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("expired session kept: %d %v", n, err)
	}
}
