// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

func TestArtifacts(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var repoID int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	ingest := func(content string) *blob.Upload {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	a, err := s.Put(ctx, repoID, "dir/a.txt", ingest("one"), artifact.PutOptions{ContentType: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Size != 3 || a.ContentType != "text/plain" || !blob.ValidDigest(a.Digest) {
		t.Errorf("Put = %+v", a)
	}
	if _, err := s.Put(ctx, repoID, "dir/a.txt", ingest("two"), artifact.PutOptions{}); !errors.Is(err, artifact.ErrExists) {
		t.Errorf("overwrite without permission: %v", err)
	}
	b, err := s.Put(ctx, repoID, "dir/a.txt", ingest("three"), artifact.PutOptions{Overwrite: true})
	if err != nil || b.Size != 5 || b.ContentType != "application/octet-stream" {
		t.Errorf("overwrite = %+v, %v", b, err)
	}
	if _, err := s.Put(ctx, repoID, "../x", ingest("x"), artifact.PutOptions{}); !errors.Is(err, artifact.ErrInvalidPath) {
		t.Errorf("bad path: %v", err)
	}
	_, _ = s.Put(ctx, repoID, "dir/b.txt", ingest("b"), artifact.PutOptions{})
	_, _ = s.Put(ctx, repoID, "other/c.txt", ingest("c"), artifact.PutOptions{})

	got, err := s.Get(ctx, repoID, "dir/a.txt")
	if err != nil || got.Digest != b.Digest {
		t.Errorf("Get = %+v, %v", got, err)
	}
	list, err := s.List(ctx, repoID, "dir/", "", 10)
	if err != nil || len(list) != 2 || list[0].Path != "dir/a.txt" {
		t.Errorf("List = %v, %v", list, err)
	}
	list, _ = s.List(ctx, repoID, "dir/", "dir/a.txt", 10)
	if len(list) != 1 || list[0].Path != "dir/b.txt" {
		t.Errorf("List after = %v", list)
	}

	s.RecordDownload(got.ID)
	s.RecordDownload(got.ID)
	if err := s.FlushDownloads(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		g, _ := s.Get(ctx, repoID, "dir/a.txt")
		if g.DownloadCount == 2 && g.LastDownloadedAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("download not recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := s.Delete(ctx, repoID, "dir/a.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, repoID, "dir/a.txt"); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("Get deleted: %v", err)
	}
	if err := s.Delete(ctx, repoID, "dir/a.txt"); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("Delete twice: %v", err)
	}
}

func TestValidatePath(t *testing.T) {
	for _, p := range []string{"a", "a/b.c", "com/example/app-1.0.jar", "@scope/pkg", "with space/ok"} {
		if err := artifact.ValidatePath(p); err != nil {
			t.Errorf("ValidatePath(%q) = %v", p, err)
		}
	}
	for _, p := range []string{"", "/a", "a/", "a//b", "./a", "a/..", "a\\b", "a\x00b", "a\nb", strings.Repeat("x", 1025)} {
		if err := artifact.ValidatePath(p); err == nil {
			t.Errorf("ValidatePath(%q) = nil", p)
		}
	}
}
