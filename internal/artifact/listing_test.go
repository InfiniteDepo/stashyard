// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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

	files, err := s.Files(ctx, repoID, "", hidden, "", 100, true)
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
	page, err := s.Files(ctx, repoID, "a/", hidden, "a/b/two.txt", 1, true)
	if err != nil || len(page) != 1 || page[0].Path != "a/one.txt" {
		t.Errorf("Files after a/b/two.txt = %+v, %v", page, err)
	}

	children, err := s.Children(ctx, repoID, "", hidden, 100, true)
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
	children, err = s.Children(ctx, repoID, "a/", hidden, 100, true)
	if err != nil || len(children) != 2 || children[0].Name != "b" || children[1].Name != "one.txt" ||
		len(children[1].SHA1) != 40 {
		t.Errorf("Children of a/ = %+v, %v", children, err)
	}
	if children, err := s.Children(ctx, repoID, "_m/", hidden, 100, true); err != nil || len(children) != 0 {
		t.Errorf("a hidden folder's children = %+v, %v", children, err)
	}
	if children, err := s.Children(ctx, repoID, "", hidden, 1, true); err != nil || len(children) != 1 {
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
		_, err := st.Files(ctx, 1, "", nil, "", 10, true)
		return err
	}); err != nil {
		t.Errorf("a quick query: %v", err)
	}
}

// TestSearchPlans: ReadOnlySearch plans each statement for its arguments, also in a statement prepared and run many times,
// and keeps ReadOnly's timeout and read-only transaction; ReadOnly leaves planning to the server's setting.
func TestSearchPlans(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	s := NewStore(pool, blob.NewStore(pool, d), slog.New(slog.DiscardHandler))
	show := func(st *Store, name string) string {
		var v string
		if err := st.q.QueryRow(ctx, "SELECT current_setting($1)", name).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := s.ReadOnlySearch(ctx, 1500*time.Millisecond, func(st *Store) error {
		if m := show(st, "plan_cache_mode"); m != "force_custom_plan" {
			t.Errorf("plan_cache_mode in ReadOnlySearch = %s", m)
		}
		if v := show(st, "statement_timeout"); v != "1500ms" {
			t.Errorf("statement_timeout in ReadOnlySearch = %s", v)
		}
		if v := show(st, "transaction_read_only"); v != "on" {
			t.Errorf("transaction_read_only in ReadOnlySearch = %s", v)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReadOnly(ctx, time.Second, func(st *Store) error {
		if m := show(st, "plan_cache_mode"); m != "auto" {
			t.Errorf("plan_cache_mode in ReadOnly = %s, want the default", m)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestPrefixUpper: the least string above every string starting with a prefix, in byte order, and valid UTF-8.
func TestPrefixUpper(t *testing.T) {
	for _, c := range []struct {
		prefix, upper string
		ok            bool
	}{
		{"", "", false},
		{"a/", "a0", true},
		{"org/acme/", "org/acme0", true},
		{"é/", "é0", true},
		{"dir/é", "dir/ê", true},            // a two-byte character: C3 A9 to C3 AA
		{"x/ÿ", "x/Ā", true},                // U+00FF (C3 BF) to U+0100 (C4 80), not the invalid C3 C0
		{"x/퟿", "x/", true},                // past the surrogates
		{"x/\U0010ffff", "x0", true},        // the last character has no next one: dropped, and "/" goes up
		{"\U0010ffff\U0010ffff", "", false}, // nothing left
		{"a/\xff", "", false},               // not UTF-8 (no stored path is): no bound, starts_with still filters
		{"日本/", "日本0", true},
	} {
		upper, ok := PrefixUpper(c.prefix)
		if upper != c.upper || ok != c.ok {
			t.Errorf("PrefixUpper(%q) = %q, %v, want %q, %v", c.prefix, upper, ok, c.upper, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if !utf8.ValidString(upper) || upper <= c.prefix {
			t.Errorf("PrefixUpper(%q) = %q: not valid UTF-8 above the prefix", c.prefix, upper)
		}
		for _, suffix := range []string{"", "x", "\U0010ffff\U0010ffff", "zzz/ÿÿ"} {
			if s := c.prefix + suffix; s >= upper {
				t.Errorf("PrefixUpper(%q) = %q is not above %q", c.prefix, upper, s)
			}
		}
	}
}

// TestFilesRange: the files under a folder are found by a range scan of the index in byte order, so listing a
// folder reads only its files, and the range is exact at its edges (names sorting just before and after the folder,
// other cases, other characters).
func TestFilesRange(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var repoID, other int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('o', 'generic', 'local') RETURNING id`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	u, err := blobs.Ingest(ctx, strings.NewReader("x"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Put(ctx, repoID, "a.txt", u, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a/one", "a/b/two", "a0/no", "A/no", "a-/no", "a/é", "é/yes", "é0/no", "ê/no", "ab/no"} {
		if _, err := pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size) VALUES ($1, $2, $3, 1)`,
			repoID, p, a.Digest); err != nil {
			t.Fatal(err)
		}
	}
	// Many files elsewhere, so the planner prefers the index, as it would on a real repository.
	if _, err := pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT $1::bigint, 'z/' || g, $3, 1 FROM generate_series(1, 20000) g
		UNION ALL SELECT $2::bigint, 'a/' || g, $3, 1 FROM generate_series(1, 20000) g`, repoID, other, a.Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "ANALYZE artifacts"); err != nil {
		t.Fatal(err)
	}
	paths := func(prefix string) string {
		files, err := s.Files(ctx, repoID, prefix, nil, "", 100, true)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range files {
			out = append(out, f.Path)
		}
		return strings.Join(out, " ")
	}
	if got := paths("a/"); got != "a/b/two a/one a/é" {
		t.Errorf("files under a/ = %q", got)
	}
	if got := paths("é/"); got != "é/yes" {
		t.Errorf("files under é/ = %q", got)
	}
	children, err := s.Children(ctx, repoID, "a/", nil, 100, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(children) != 3 || children[0].Name != "b" || children[1].Name != "one" || children[2].Name != "é" {
		t.Errorf("children of a/ = %+v", children)
	}
	// Without detail, the same names and times, with no checksum or properties: no lookup per file.
	brief, err := s.Children(ctx, repoID, "a/", nil, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range brief {
		d := children[i]
		if c.Name != d.Name || c.Folder != d.Folder || !c.CreatedAt.Equal(d.CreatedAt) || !c.UpdatedAt.Equal(d.UpdatedAt) ||
			c.Size != d.Size || c.SHA1 != "" || c.SHA256 != "" || c.HasProperties {
			t.Errorf("brief child %d = %+v, with detail %+v", i, c, d)
		}
	}
	if len(brief) != len(children) || children[1].SHA256 == "" {
		t.Errorf("children of a/: %+v brief, %+v with detail", brief, children)
	}
	for name, q := range map[string]func() (string, []any){
		"Files without properties": func() (string, []any) { return filesQuery(repoID, "a/", nil, "", 1000, false) },
		"Children without detail":  func() (string, []any) { return childrenQuery(repoID, "a/", nil, 1000, false) },
	} {
		sql, _ := q()
		if strings.Contains(sql, "artifact_properties") || name == "Children without detail" && strings.Contains(sql, "blobs") {
			t.Errorf("%s reads more than it needs: %s", name, sql)
		}
	}

	for name, q := range map[string]func() (string, []any){
		"Files":    func() (string, []any) { return filesQuery(repoID, "a/", []string{"_m"}, "", 1000, true) },
		"Children": func() (string, []any) { return childrenQuery(repoID, "a/", []string{"_m"}, 1000, true) },
	} {
		sql, args := q()
		rows, err := pool.Query(ctx, "EXPLAIN "+sql, args...)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for rows.Next() {
			var l string
			if err := rows.Scan(&l); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, l)
		}
		rows.Close()
		text := strings.Join(lines, "\n")
		// The range is an index condition on artifacts_repository_path_c: the files of the folder alone are read.
		if !regexp.MustCompile(`(?m)Index Scan (?:using|on) artifacts_repository_path_c.*\n\s*Index Cond: .*\(\(path\)::text >= 'a/'::text\) AND \(\(path\)::text < 'a0'::text\)`).MatchString(text) ||
			strings.Contains(text, "Seq Scan on artifacts") {
			t.Errorf("%s does not scan a range of the index:\n%s", name, text)
		}
	}
}
