// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/artifactory/aql"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// scanFiles is how many files scanWorld holds: more than two of scan's itemPage-row pages.
const scanFiles = 2500

// scanWorld is a repository of scanFiles files, f0000.bin to f2499.bin, every third of which (f0000, f0003, ...) the
// caller may not read, and a Handler that says so; and its database.
func scanWorld(t *testing.T) (*Handler, *artifact.Store, *repo.Repository, []string, *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	st := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	rp := &repo.Repository{Name: "r", Format: "generic", Kind: repo.Local}
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&rp.ID); err != nil {
		t.Fatal(err)
	}
	u, err := blobs.Ingest(ctx, strings.NewReader("x"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	a, err := st.Put(ctx, rp.ID, "f0000.bin", u, artifact.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT $1::bigint, 'f' || lpad(g::text, 4, '0') || '.bin', $2, 1 FROM generate_series(1, $3::int - 1) g`,
		rp.ID, a.Digest, scanFiles); err != nil {
		t.Fatal(err)
	}
	h := New(Options{})
	h.allowed = func(_ context.Context, _ *auth.Principal, _ *repo.Repository, path string, _ auth.Action) (bool, error) {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(path, "f"), ".bin"))
		return err == nil && n%3 != 0, err
	}
	var visible []string
	for n := range scanFiles {
		if n%3 != 0 {
			visible = append(visible, fmt.Sprintf("f%04d.bin", n))
		}
	}
	return h, st, rp, visible, pool
}

// TestScanPages: scan's offset and limit (AQL's .offset and .limit) give exactly the files they name, and more
// whether others follow, when the readable and unreadable files are mixed within each page, the window crosses a
// page boundary, or it reaches the last file; and so when every file is readable.
func TestScanPages(t *testing.T) {
	ctx := context.Background()
	h, st, rp, visible, _ := scanWorld(t)
	q, err := aql.Parse(`items.find({"name":{"$match":"*.bin"}})`)
	if err != nil {
		t.Fatal(err)
	}
	all := make([]string, scanFiles)
	for n := range all {
		all[n] = fmt.Sprintf("f%04d.bin", n)
	}
	for _, everywhere := range []bool{false, true} {
		want := visible
		if everywhere {
			want = all
		}
		n := len(want)
		for _, c := range []struct{ offset, limit int }{
			{0, 10},
			{0, 1000},      // a page of 1,001 rows
			{660, 20},      // across row 1,000, the first page's end, with unreadable rows
			{995, 10},      // across it when every row is readable
			{1300, 400},    // across row 2,000
			{n - 10, 10},   // up to the last file exactly: no more
			{n - 11, 10},   // one file short of it: more
			{n - 6, 10},    // past it
			{n, 10},        // none left
			{1, scanFiles}, // the whole rest in one window
		} {
			s := &searchScope{repos: map[int64]*repo.Repository{rp.ID: rp}, everywhere: map[int64]bool{rp.ID: everywhere}}
			items, more, cut, err := h.scan(ctx, st, nil, q, s, c.offset, c.limit, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, it := range items {
				got = append(got, it.Path)
			}
			end := min(c.offset+c.limit, n)
			wantItems := want[min(c.offset, n):end]
			if !slices.Equal(got, wantItems) || more != (n > c.offset+c.limit) || cut {
				t.Errorf("everywhere %v, offset %d, limit %d: %d items %v...; more %v, cut %v; want %d items %v..., more %v",
					everywhere, c.offset, c.limit, len(got), head(got), more, cut, len(wantItems), head(wantItems),
					n > c.offset+c.limit)
			}
		}
	}
}

// TestListingPages: a listing reads its files in statements of at most listRows, and gives every readable file
// once, in order, whether it takes one statement or several, for a caller who may read only some paths and for one
// who may read everything; more than ListingMax is tooMany. A folder whose files, over several pages, are all hidden
// from the caller answers as empty, also when it holds more than ListingMax.
func TestListingPages(t *testing.T) {
	ctx := context.Background()
	h, st, rp, visible, pool := scanWorld(t)
	all := make([]string, scanFiles)
	for n := range all {
		all[n] = fmt.Sprintf("f%04d.bin", n)
	}
	for _, everywhere := range []bool{false, true} {
		want := visible
		h.allowedEverywhere = nil
		if everywhere {
			want = all
			h.allowedEverywhere = func(context.Context, *auth.Principal, *repo.Repository, auth.Action) (bool, error) {
				return true, nil
			}
		}
		for _, c := range []struct {
			listRows, max int
			tooMany       bool
		}{
			{listStatementRows, scanFiles, false}, // one statement
			{1000, scanFiles, false},              // three, the last short
			{1250, scanFiles, false},              // two full ones, then an empty one
			{7, scanFiles, false},
			{1000, scanFiles - 1, true},
			{7, scanFiles - 1, true},
		} {
			h.listRows, h.opts.ListingMax = c.listRows, c.max
			files, err := h.files(ctx, st, nil, rp, "", false)
			if c.tooMany {
				if err == nil || err.Error() != h.tooMany().Error() {
					t.Errorf("everywhere %v, listRows %d, ListingMax %d: %d files, %v; want tooMany", everywhere,
						c.listRows, c.max, len(files), err)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range files {
				got = append(got, f.Path)
			}
			if !slices.Equal(got, want) {
				t.Errorf("everywhere %v, listRows %d, ListingMax %d: %d files %v..., want %d", everywhere, c.listRows,
					c.max, len(got), head(got), len(want))
			}
		}
	}

	// A folder of 30 files, all hidden from the caller.
	h.allowedEverywhere = nil
	if _, err := pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT repository_id, 'hidden/' || path, blob_digest, size FROM artifacts WHERE repository_id = $1 AND path < 'f0030'`,
		rp.ID); err != nil {
		t.Fatal(err)
	}
	allowed := h.allowed
	h.allowed = func(ctx context.Context, p *auth.Principal, rp *repo.Repository, path string, a auth.Action) (bool, error) {
		if strings.HasPrefix(path, "hidden/") {
			return false, nil
		}
		return allowed(ctx, p, rp, path, a)
	}
	for _, c := range []struct{ listRows, max int }{{7, scanFiles}, {7, 20}, {listStatementRows, 20}} {
		h.listRows, h.opts.ListingMax = c.listRows, c.max
		files, err := h.files(ctx, st, nil, rp, "hidden/", false)
		if err != nil || len(files) != 0 {
			t.Errorf("hidden folder, listRows %d, ListingMax %d: %d files, %v; want none", c.listRows, c.max, len(files), err)
		}
	}
}

// TestListingDeadline: opts.ListingTimeout bounds a whole listing, every page of it: one that pages past it is
// errTooExpensive, the answer a statement past its own timeout gets.
func TestListingDeadline(t *testing.T) {
	ctx := context.Background()
	h, st, rp, _, _ := scanWorld(t)
	var checked atomic.Int64
	allowed := h.allowed
	h.allowed = func(ctx context.Context, p *auth.Principal, rp *repo.Repository, path string, a auth.Action) (bool, error) {
		checked.Add(1)
		time.Sleep(time.Millisecond) // 2.5 s for the whole repository
		return allowed(ctx, p, rp, path, a)
	}
	h.listRows, h.opts.ListingMax, h.opts.ListingTimeout = 7, scanFiles, 200*time.Millisecond
	start := time.Now()
	err := h.readListing(ctx, st, func(ctx context.Context, st *artifact.Store) error {
		_, err := h.files(ctx, st, nil, rp, "", false)
		return err
	})
	if !errors.Is(err, errTooExpensive) {
		t.Fatalf("err = %v, want errTooExpensive", err)
	}
	if n := checked.Load(); n <= int64(h.listRows) || n >= scanFiles {
		t.Errorf("%d files checked: want several pages, not all", n)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the listing took %v, well past its 200ms bound", took)
	}
}

func head(s []string) []string { return s[:min(len(s), 3)] }
