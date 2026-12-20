// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/infinitedepo/stashyard/internal/builds"
)

// fakeBuilds holds builds 1..n, newest first; each has builds.MaxArtifacts artifacts in repo, of which the caller may
// read all but the last unless the build is readable.
type fakeBuilds struct {
	n        int64
	repo     string
	readable map[int64]bool
	// first moves the artifact the caller may not read to the front.
	first bool
}

func (f *fakeBuilds) List(_ context.Context, _ string, before int64, limit int) ([]*builds.Build, error) {
	var out []*builds.Build
	for id := f.n; id >= 1 && len(out) < limit; id-- {
		if before == 0 || id < before {
			out = append(out, &builds.Build{ID: id, Name: "app", Number: fmt.Sprint(id), Count: builds.MaxArtifacts,
				Repositories: []string{f.repo}})
		}
	}
	return out, nil
}

func (f *fakeBuilds) ArtifactsIn(_ context.Context, id int64, repos []string, after builds.Item, limit int) ([]builds.Item, error) {
	if !slices.Contains(repos, f.repo) {
		return nil, nil
	}
	secret := builds.MaxArtifacts - 1
	if f.first {
		secret = 0
	}
	var out []builds.Item
	for i := 0; i < builds.MaxArtifacts && len(out) < limit; i++ {
		p := fmt.Sprintf("p%05d", i)
		if after.Path != "" && p <= after.Path {
			continue
		}
		if i == secret && !f.readable[id] {
			p = "secret/" + p
		}
		out = append(out, builds.Item{Repository: f.repo, Path: p})
	}
	return out, nil
}

func lister(f *fakeBuilds, acc access) *buildLister {
	return &buildLister{
		src:    f,
		named:  func(string) (bool, error) { return true, nil },
		access: func(string) (access, error) { return acc, nil },
		read:   func(_, path string) bool { return len(path) < 7 || path[:7] != "secret/" },
		empty:  func(*builds.Build) bool { return false },
	}
}

// TestBuildListBounded: whatever the limit and whatever the caller may read, one listing request reads a bounded
// number of rows in a bounded number of queries, and paging still makes progress to the builds it may read.
func TestBuildListBounded(t *testing.T) {
	maxQueries := listBudget / listQueryCost
	// The worst case: path-limited reads, each build unreadable only at its last artifact, one readable build at
	// the end.
	f := &fakeBuilds{n: 40, repo: "part", readable: map[int64]bool{1: true}}
	var found []string
	var before int64
	for req := 0; ; req++ {
		if req > 40 {
			t.Fatal("paging makes no progress")
		}
		l := lister(f, partly)
		got, next, err := l.list(t.Context(), "", before, 1)
		if err != nil {
			t.Fatal(err)
		}
		if l.spent > listBudget || l.queries > maxQueries || l.rows > listBudget {
			t.Fatalf("request %d: %d units, %d queries, %d rows", req, l.spent, l.queries, l.rows)
		}
		for _, b := range got {
			found = append(found, b.Number)
		}
		if next == 0 {
			break
		}
		if before != 0 && next >= before {
			t.Fatalf("request %d: next %d after before %d", req, next, before)
		}
		before = next
	}
	if !slices.Equal(found, []string{"1"}) {
		t.Errorf("found %v", found)
	}

	// Repositories the caller may not read at all cost no artifact queries; the builds scanned are bounded too.
	f = &fakeBuilds{n: 100000, repo: "secret"}
	l := lister(f, nowhere)
	got, next, err := l.list(t.Context(), "", 0, 1)
	if err != nil || len(got) != 0 || next == 0 {
		t.Fatalf("nowhere: %d builds, next %d, %v", len(got), next, err)
	}
	if l.spent > listBudget || l.rows != 0 || l.queries > maxQueries {
		t.Fatalf("nowhere: %d units, %d queries, %d rows", l.spent, l.queries, l.rows)
	}
	// ... in few queries of many builds each, so paging past them takes few requests.
	if l.queries > 10 || next > f.n-2000 {
		t.Fatalf("nowhere: %d queries scanned down to %d", l.queries, next)
	}

	// Reading stops at the first artifact the caller may not read.
	f = &fakeBuilds{n: 1, repo: "part", first: true}
	l = lister(f, partly)
	if got, _, err := l.list(t.Context(), "", 0, 1); err != nil || len(got) != 0 || l.rows > listChunk {
		t.Fatalf("unreadable first: %d builds, %d rows, %v", len(got), l.rows, err)
	}

	// Readable everywhere: one query for a small page, whatever the limit.
	l = lister(f, everywhere)
	if got, _, err := l.list(t.Context(), "", 0, 1); err != nil || len(got) != 1 || l.queries != 1 {
		t.Fatalf("everywhere: %d builds, %d queries, %v", len(got), l.queries, err)
	}

	// A build name the caller may not read hides its builds like unreadable artifacts do, with no artifact query.
	l = lister(f, everywhere)
	l.named = func(string) (bool, error) { return false, nil }
	if got, next, err := l.list(t.Context(), "", 0, 1); err != nil || len(got) != 0 || next != 0 || l.rows != 0 {
		t.Fatalf("hidden name: %d builds, next %d, %d rows, %v", len(got), next, l.rows, err)
	}
}
