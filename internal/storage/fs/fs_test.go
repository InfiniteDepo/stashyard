// SPDX-License-Identifier: Apache-2.0

package fs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/servertiming"
	"github.com/infinitedepo/stashyard/internal/storage"
	"github.com/infinitedepo/stashyard/internal/storage/storagetest"
)

func TestConformance(t *testing.T) {
	d, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	storagetest.Run(t, d)
}

func TestCleanTemp(t *testing.T) {
	root := t.TempDir()
	d, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(root, tmpDir, "put-stale")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.CleanTemp(func(os.FileInfo) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale temp file still present: %v", err)
	}
}

func TestPutCancelledContext(t *testing.T) {
	d, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Put(ctx, "k", strings.NewReader("data")); err == nil {
		t.Error("Put with cancelled context should fail")
	}
}

func TestPingUnwritable(t *testing.T) {
	root := t.TempDir()
	d, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, tmpDir)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := d.Ping(ctx); err == nil {
		t.Error("Ping should fail when the temp directory is gone")
	}
}

// TestPutTemporary: a temporary object (storage.Temporary) is written and synced like any other, but its directory
// is not synced (Move syncs the one it lands in); another object's is. The phases come from servertiming.
func TestPutTemporary(t *testing.T) {
	d, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	phases := func(ctx context.Context, key string) string {
		ctx, tm := servertiming.New(ctx)
		if _, err := d.Put(ctx, key, strings.NewReader("content")); err != nil {
			t.Fatal(err)
		}
		return tm.Header()
	}
	tmp := phases(storage.Temporary(context.Background()), "uploads/x")
	if !strings.Contains(tmp, "fsync;") || strings.Contains(tmp, "dirsync") {
		t.Errorf("temporary Put: %s; want fsync and no dirsync", tmp)
	}
	kept := phases(context.Background(), "blobs/x")
	if !strings.Contains(kept, "fsync;") || !strings.Contains(kept, "dirsync") {
		t.Errorf("Put: %s; want fsync and dirsync", kept)
	}
	ctx, tm := servertiming.New(context.Background())
	if err := d.Move(ctx, "uploads/x", "blobs/y"); err != nil {
		t.Fatal(err)
	}
	if h := tm.Header(); !strings.Contains(h, "dirsync") {
		t.Errorf("Move: %s; want dirsync", h)
	}
	rc, err := d.Get(context.Background(), "blobs/y", 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()
}
