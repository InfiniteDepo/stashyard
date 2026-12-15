// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// TestFilesAndChildren: the storage listings' queries leave out the paths in hidden folders, at the root and below
// it (with LIKE's wildcards in a folder's name taken literally), and summarise folders by their oldest and newest
// files.
func TestFilesAndChildren(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var repoID int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	put := func(path, content string) *Artifact {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.Put(ctx, repoID, path, u, PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	put("a/one.txt", "1")
	put("a/b/two.txt", "22")
	put("_m/hidden.json", "h")
	put("a/_m/hidden.json", "h")
	put("xm/kept.txt", "k")   // "_m" as a LIKE pattern would match "xm"
	put("a/x%/kept.txt", "k") // and "%" in a name is literal
	top := put("top.txt", "333")
	if _, err := s.MergeProperties(ctx, repoID, "top.txt", map[string]string{"k": "v"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE blobs SET sha1 = NULL WHERE digest = $1", top.Digest); err != nil {
		t.Fatal(err)
	}
	hidden := []string{"_m", "x%"}

	files, err := s.Files(ctx, repoID, "", hidden, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	if got := strings.Join(paths, " "); got != "a/b/two.txt a/one.txt top.txt xm/kept.txt" {
		t.Errorf("Files = %s", got)
	}
	if f := files[2]; f.Size != 3 || f.SHA1 != "" || !f.HasProperties {
		t.Errorf("top.txt = %+v, want no sha1 yet and properties", f)
	}
	if f := files[1]; len(f.SHA1) != 40 || f.HasProperties {
		t.Errorf("a/one.txt = %+v", f)
	}
	page, err := s.Files(ctx, repoID, "a/", hidden, "a/b/two.txt", 1)
	if err != nil || len(page) != 1 || page[0].Path != "a/one.txt" {
		t.Errorf("Files after a/b/two.txt = %+v, %v", page, err)
	}

	children, err := s.Children(ctx, repoID, "", hidden, 100)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range children {
		names = append(names, c.Name)
		if c.Folder != (c.Name != "top.txt") {
			t.Errorf("%s: folder %v", c.Name, c.Folder)
		}
	}
	if got := strings.Join(names, " "); got != "a top.txt xm" {
		t.Errorf("Children = %s", got)
	}
	if c := children[1]; c.Size != 3 || c.SHA1 != "" || !c.HasProperties {
		t.Errorf("top.txt = %+v", c)
	}
	if c := children[0]; c.Size != 0 || c.SHA1 != "" || c.HasProperties || c.CreatedAt.After(c.UpdatedAt) {
		t.Errorf("a = %+v", c)
	}
	children, err = s.Children(ctx, repoID, "a/", hidden, 100)
	if err != nil || len(children) != 2 || children[0].Name != "b" || children[1].Name != "one.txt" ||
		len(children[1].SHA1) != 40 {
		t.Errorf("Children of a/ = %+v, %v", children, err)
	}
	if children, err := s.Children(ctx, repoID, "_m/", hidden, 100); err != nil || len(children) != 0 {
		t.Errorf("a hidden folder's children = %+v, %v", children, err)
	}
	if children, err := s.Children(ctx, repoID, "", hidden, 1); err != nil || len(children) != 1 {
		t.Errorf("limit 1 = %+v, %v", children, err)
	}
}

// TestReadOnly: the store ReadOnly gives cannot write, and a statement past the timeout is ErrTooExpensive.
func TestReadOnly(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	s := NewStore(pool, blob.NewStore(pool, d), slog.New(slog.DiscardHandler))
	err := s.ReadOnly(ctx, time.Second, func(st *Store) error {
		_, err := st.q.Exec(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('w', 'generic', 'local')`)
		return err
	})
	if err == nil || errors.Is(err, ErrTooExpensive) {
		t.Errorf("a write in ReadOnly: %v", err)
	}
	err = s.ReadOnly(ctx, 50*time.Millisecond, func(st *Store) error {
		_, err := st.q.Exec(ctx, "SELECT pg_sleep(2)")
		return err
	})
	if !errors.Is(err, ErrTooExpensive) {
		t.Errorf("a slow statement: %v, want ErrTooExpensive", err)
	}
	if err := s.ReadOnly(ctx, time.Second, func(st *Store) error {
		_, err := st.Files(ctx, 1, "", nil, "", 10)
		return err
	}); err != nil {
		t.Errorf("a quick query: %v", err)
	}
}
