// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"

	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// A listing reads builds a page at a time and, for each, decides whether the caller may read all of its artifacts.
// What one request may read is bounded by a budget in units: a query costs listQueryCost, a build row listBuildCost
// and an artifact row 1. Builds are read listPageSize at a time whatever the limit, and artifacts are read only in
// repositories the caller may read in part (path-limited grants), listChunk at a time, stopping at the first one the
// caller may not read. When the budget runs out, the page ends early with next set.
const (
	listPageSize  = 500
	listChunk     = 500
	listBudget    = 20000
	listQueryCost = 100
	listBuildCost = 5
	// listBuildMax is the most checking one build may cost: every artifact, in full chunks, and one more query.
	listBuildMax = builds.MaxArtifacts + (builds.MaxArtifacts/listChunk+1)*listQueryCost
)

// access is what a caller may read in a repository.
type access int

const (
	nowhere access = iota
	partly
	everywhere
)

// buildSource is what a listing reads builds from (*builds.Store).
type buildSource interface {
	List(ctx context.Context, name string, before int64, limit int) ([]*builds.Build, error)
	ArtifactsIn(ctx context.Context, id int64, repos []string, after builds.Item, limit int) ([]builds.Item, error)
}

// buildLister lists the builds a caller may read.
type buildLister struct {
	src buildSource
	// named tells whether the caller may read builds of a name (ADR 0022): a check in memory, the same for every
	// build, so one hidden by its name costs what one hidden by its artifacts does.
	named func(name string) (bool, error)
	// access tells what the caller may read in a repository; read whether they may read a path in it.
	access func(repo string) (access, error)
	read   func(repo, path string) bool
	// empty tells whether the caller may see a build without artifacts (its creator, administrators).
	empty func(b *builds.Build) bool
	// spent counts the units used, queries the queries made, rows the artifact rows read (for tests).
	spent, queries, rows int
}

// list returns up to limit builds the caller may read, named name if set, with ids below before if it is not zero,
// newest first; next, if not zero, is the before of the next page.
func (l *buildLister) list(ctx context.Context, name string, before int64, limit int) (found []*builds.Build, next int64, err error) {
	found = []*builds.Build{}
	checked := 0
	for {
		if l.spent+listQueryCost+listPageSize*listBuildCost > listBudget && checked > 0 {
			return found, before, nil
		}
		l.query()
		page, err := l.src.List(ctx, name, before, listPageSize)
		if err != nil {
			return nil, 0, err
		}
		l.spent += len(page) * listBuildCost
		for _, b := range page {
			ok, partial, err := l.classify(b)
			if err != nil {
				return nil, 0, err
			}
			if partial != nil {
				// Check only if a whole build fits in what is left, so every request checks at least one.
				if checked > 0 && l.spent+listBuildMax > listBudget {
					return found, before, nil
				}
				if ok, err = l.readAll(ctx, b.ID, partial); err != nil {
					return nil, 0, err
				}
			}
			checked++
			before = b.ID
			if ok {
				found = append(found, b)
				if len(found) == limit {
					return found, before, nil
				}
			}
		}
		if len(page) < listPageSize {
			return found, 0, nil
		}
	}
}

func (l *buildLister) query() {
	l.spent += listQueryCost
	l.queries++
}

// classify decides, without reading artifacts, whether the caller may read the build: ok if so, or the repositories
// whose paths must be checked (partial).
func (l *buildLister) classify(b *builds.Build) (ok bool, partial []string, err error) {
	if ok, err := l.named(b.Name); err != nil || !ok {
		return false, nil, err
	}
	if b.Count == 0 {
		return l.empty(b), nil, nil
	}
	for _, name := range b.Repositories {
		acc, err := l.access(name)
		if err != nil {
			if httpx.Status(err) >= 500 {
				return false, nil, err
			}
			acc = nowhere
		}
		switch acc {
		case nowhere:
			return false, nil, nil
		case partly:
			partial = append(partial, name)
		}
	}
	return true, partial, nil
}

// readAll reads build id's artifacts in the repositories repos, a chunk at a time, until one the caller may not
// read.
func (l *buildLister) readAll(ctx context.Context, id int64, repos []string) (bool, error) {
	var after builds.Item
	for {
		l.query()
		chunk, err := l.src.ArtifactsIn(ctx, id, repos, after, listChunk)
		if err != nil {
			return false, err
		}
		l.spent += len(chunk)
		l.rows += len(chunk)
		for _, it := range chunk {
			if !l.read(it.Repository, it.Path) {
				return false, nil
			}
		}
		if len(chunk) < listChunk {
			return true, nil
		}
		after = chunk[len(chunk)-1]
	}
}
