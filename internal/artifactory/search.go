// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/artifactory/aql"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// AQL: POST api/search/aql (ADR 0020, rollout step 5), the subset of Artifactory's query language the JFrog CLI
// sends for jf rt download, search, delete, set-props and delete-props: items.find over repo, path, name, type,
// size, times, users, checksums and @properties, with $and, $or, $eq, $ne, $match, $nmatch, $gt, $gte, $lt and
// $lte, and .include, .sort, .offset and .limit (internal/artifactory/aql).
//
// What the caller may not read takes no part: the repositories it may read are resolved first, and SQL only ever
// reads rows of those (repository_id = ANY(readable)). A repository a criterion names that the caller may not read
// costs the same lookups as one that does not exist (readableAt) and matches nothing, as a missing one does, so
// both answer the same empty 200. Within a readable repository, files the caller's grants do not cover and folders
// the format hides (format.Hidden) are dropped as the rows are read, so they fill no result and count in no total.
// Every query runs in a read-only transaction whose statements time out (artifactory.aql.timeout), and reads at most
// a bounded number of rows (maxScan).

// Defaults of artifactory.aql (ADR 0020), used when Options leaves them unset.
const (
	defaultAQLMaxQuery   = 6000
	defaultAQLMaxResults = 10000
	defaultAQLTimeout    = 10 * time.Second
)

// maxWindow bounds .offset plus .limit: the rows past the offset are read and dropped.
const maxWindow = 100_000

// scanSlack is how many rows past offset+limit a query may read that the caller may not see (grants limited to some
// paths, hidden folders) before its result is trimmed: the work stays bounded whatever the repository holds.
const scanSlack = 100_000

// sortedSlack is scanSlack for a sorted query, whose whole window is held in memory at once.
const sortedSlack = 10_000

// itemPage is how many rows a query reads per statement.
const itemPage = 1000

// trimmedNotice is Artifactory's notification for a result cut short.
const trimmedNotice = "AQL query reached the search hard limit, results are trimmed."

// errAQLAnonymous refuses AQL to anonymous callers, as Artifactory does.
var errAQLAnonymous = httpx.Public(fmt.Errorf("%w: AQL needs a signed-in caller", auth.ErrUnauthenticated))

// errAQLTooExpensive answers a query that ran past artifactory.aql.timeout, which bounds the whole request.
var errAQLTooExpensive = httpx.Public(fmt.Errorf("%w: query too expensive: it ran longer than artifactory.aql.timeout; "+
	"narrow it (repo and path) or drop .sort", httpx.ErrBadRequest))

// aqlResult is the answer to a query, as Artifactory gives it.
type aqlResult struct {
	Results []aqlItem `json:"results"`
	Range   aqlRange  `json:"range"`
}

type aqlRange struct {
	StartPos     int    `json:"start_pos"`
	EndPos       int    `json:"end_pos"`
	Total        int    `json:"total"`
	Limit        *int   `json:"limit,omitempty"`
	Notification string `json:"notification,omitempty"`
}

// aqlItem is one result: the fields the query includes, in Artifactory's order.
type aqlItem struct {
	Repo         string        `json:"repo"`
	Path         string        `json:"path"`
	Name         string        `json:"name"`
	Type         string        `json:"type,omitempty"`
	Size         *int64        `json:"size,omitempty"`
	Created      string        `json:"created,omitempty"`
	CreatedBy    *string       `json:"created_by,omitempty"`
	Modified     string        `json:"modified,omitempty"`
	ModifiedBy   *string       `json:"modified_by,omitempty"`
	Updated      string        `json:"updated,omitempty"`
	ActualMD5    *string       `json:"actual_md5,omitempty"`
	ActualSHA1   *string       `json:"actual_sha1,omitempty"`
	OriginalMD5  *string       `json:"original_md5,omitempty"`
	OriginalSHA1 *string       `json:"original_sha1,omitempty"`
	SHA256       string        `json:"sha256,omitempty"`
	Properties   []aqlProperty `json:"properties,omitempty"`
}

type aqlProperty struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// searchScope is what a query may read: the repositories the caller may read that store files, and how to name
// them and check their files.
type searchScope struct {
	repos map[int64]*repo.Repository
	// keys name each repository in results: <remote>-cache for a remote, or the alias a criterion named it by.
	keys map[int64]string
	// everywhere marks the repositories whose every file the caller may read and whose format hides no folder: their
	// rows need no check.
	everywhere map[int64]bool
	// virtuals are the virtual repositories the caller may read, readableVirtual their IDs, byName every repository.
	virtuals        []*repo.Repository
	readableVirtual map[int64]bool
	byName          map[string]*repo.Repository
}

// members are the repositories in s a virtual repository reads from: its readable local and remote members, and
// those of its readable virtual members, to maxVirtualDepth levels. Members the caller may not read, and what a
// virtual member it may not read holds, are left out from the
// definitions in memory, with no lookup, so a hidden member costs what a missing one does.
func (s *searchScope) members(rp *repo.Repository, depth int) []int64 {
	if rp.Virtual == nil || depth >= maxVirtualDepth {
		return nil
	}
	var out []int64
	for _, name := range rp.Virtual.Members {
		m := s.byName[name]
		switch {
		case m == nil:
		case m.Kind == repo.Virtual:
			if s.readableVirtual[m.ID] {
				out = append(out, s.members(m, depth+1)...)
			}
		case s.repos[m.ID] != nil:
			out = append(out, m.ID)
		}
	}
	return out
}

// allVisible reports whether the caller may see every row of every repository in s, so no row needs a check.
func (s *searchScope) allVisible() bool {
	for id := range s.repos {
		if !s.everywhere[id] {
			return false
		}
	}
	return true
}

func (s *searchScope) ids() []int64 { return slices.Sorted(maps.Keys(s.repos)) }

// aqlSearch serves POST api/search/aql.
func (h *Handler) aqlSearch(w http.ResponseWriter, r *http.Request, _ string) {
	p, err := h.opts.Auth.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	if p.Anonymous() {
		h.fail(w, errAQLAnonymous)
		return
	}
	maxQuery := cmp.Or(h.opts.AQLMaxQuery, defaultAQLMaxQuery)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(maxQuery)))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		h.fail(w, httpx.Public(fmt.Errorf("%w: the query is longer than %d bytes (artifactory.aql.maxQueryLength)",
			httpx.ErrBadRequest, maxQuery)))
		return
	}
	if err != nil {
		h.fail(w, httpx.Public(fmt.Errorf("%w: the query could not be read", httpx.ErrBadRequest)))
		return
	}
	q, err := aql.Parse(string(body))
	if err != nil {
		h.fail(w, httpx.Public(fmt.Errorf("%w: %v", httpx.ErrBadRequest, err))) //nolint:errorlint // message only
		return
	}
	maxResults := cmp.Or(h.opts.AQLMaxResults, defaultAQLMaxResults)
	limit, trimmed := maxResults, false
	if q.HasLimit {
		limit, trimmed = min(q.Limit, maxResults), q.Limit > maxResults
	}
	if q.Offset+limit > maxWindow {
		h.fail(w, httpx.Public(fmt.Errorf("%w: .offset plus .limit must be at most %d", httpx.ErrBadRequest,
			maxWindow)))
		return
	}
	scope, err := h.searchScope(r, p, q)
	if err != nil {
		h.fail(w, err)
		return
	}
	var items []artifact.Item
	var more, cut bool
	var props []artifact.ItemProperty
	// The timeout bounds the whole request, every statement of it together, as well as each statement.
	timeout := cmp.Or(h.opts.AQLTimeout, defaultAQLTimeout)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	err = h.opts.Services.Artifacts.ReadOnlySearch(ctx, timeout, func(st *artifact.Store) error {
		var err error
		if items, more, cut, err = h.scan(ctx, st, p, q, scope, q.Offset, limit, nil, false); err != nil {
			return err
		}
		if q.Properties && len(items) > 0 {
			ids := make([]int64, len(items))
			for i, it := range items {
				ids[i] = it.ID
			}
			props, err = st.ItemProperties(ctx, ids)
		}
		return err
	})
	if r.Context().Err() != nil {
		return // The client went away; there is no one to answer, and nothing failed.
	}
	if errors.Is(err, artifact.ErrTooExpensive) || ctx.Err() != nil {
		h.fail(w, errAQLTooExpensive)
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	out := aqlResult{Results: make([]aqlItem, 0, len(items))}
	byID := map[int64][]aqlProperty{}
	for _, pr := range props {
		byID[pr.ArtifactID] = append(byID[pr.ArtifactID], aqlProperty{Key: pr.Key, Value: pr.Value})
	}
	for _, it := range items {
		out.Results = append(out.Results, resultItem(q, scope.keys[it.RepositoryID], it, byID[it.ID]))
	}
	out.Range = aqlRange{StartPos: q.Offset, EndPos: q.Offset + len(items), Total: len(items)}
	if q.HasLimit {
		out.Range.Limit = &limit
	}
	// A result is trimmed when a bound of the server's cut it (maxResults, or the rows a query may read), not when
	// the caller's own .limit did.
	if cut || more && (!q.HasLimit || trimmed) {
		out.Range.Notification = trimmedNotice
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, out)
}

// searchScope resolves the repositories a query may read, and the repositories each repo criterion names.
//
// The readable repositories are the local and remote ones the caller may read (a virtual repository stores nothing
// of its own). A repo $eq or $ne names one key: it resolves as a request's key does (aliases, <remote>-cache), with
// the same lookups whether the repository is missing or hidden from the caller (readableAt), and names nothing in
// either case. A remote is named by its name or by <remote>-cache. A repo $match or $nmatch names the readable
// repositories one of whose keys (the name, <remote>-cache, an alias) matches the pattern; it never looks anything
// up.
func (h *Handler) searchScope(r *http.Request, p *auth.Principal, q *aql.Query) (*searchScope, error) {
	ctx := r.Context()
	all, err := h.list(ctx)
	if err != nil {
		return nil, err
	}
	s := &searchScope{repos: map[int64]*repo.Repository{}, keys: map[int64]string{}, everywhere: map[int64]bool{},
		readableVirtual: map[int64]bool{}, byName: map[string]*repo.Repository{}}
	aliasesOf := map[string][]string{}
	for _, key := range slices.Sorted(maps.Keys(h.opts.Aliases)) {
		name := h.opts.Aliases[key]
		aliasesOf[name] = append(aliasesOf[name], key)
	}
	for _, rp := range all {
		s.byName[rp.Name] = rp
		ok, err := h.allowed(ctx, p, rp, "", auth.Read)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if rp.Kind == repo.Virtual {
			s.virtuals = append(s.virtuals, rp)
			s.readableVirtual[rp.ID] = true
			continue
		}
		s.repos[rp.ID] = rp
		s.keys[rp.ID] = rp.Name
		if rp.Kind == repo.Remote {
			s.keys[rp.ID] = rp.Name + cacheSuffix
		}
		every, err := h.everywhere(ctx, p, rp)
		if err != nil {
			return nil, err
		}
		s.everywhere[rp.ID] = every && len(format.HiddenFolders(rp.Format)) == 0
	}
	var leafErr error
	q.Criteria.Leaves(func(n *aql.Node) {
		if n.Field != "repo" || leafErr != nil {
			return
		}
		value := n.Value.(string)
		if n.Op == aql.OpMatch || n.Op == aql.OpNmatch {
			matches := func(rp *repo.Repository) bool {
				keys := append([]string{rp.Name}, aliasesOf[rp.Name]...)
				if rp.Kind == repo.Remote {
					keys = append(keys, rp.Name+cacheSuffix)
				}
				return slices.ContainsFunc(keys, func(k string) bool { return aql.Match(value, k) })
			}
			n.Repos = []int64{}
			for _, id := range s.ids() {
				if matches(s.repos[id]) {
					n.Repos = append(n.Repos, id)
				}
			}
			// A virtual repository matched selects its members ($match only: $nmatch of a virtual's name does not
			// leave its members out).
			if n.Op == aql.OpMatch {
				for _, v := range s.virtuals {
					if matches(v) {
						n.Repos = append(n.Repos, s.members(v, 0)...)
					}
				}
				slices.Sort(n.Repos)
				n.Repos = slices.Compact(n.Repos)
			}
			return
		}
		rp, err := h.readableAt(r, p, value, "")
		if err != nil {
			leafErr = err
			return
		}
		n.Repos = []int64{}
		if rp != nil && rp.Kind == repo.Virtual && n.Op == aql.OpEq {
			n.Repos = append(n.Repos, s.members(rp, 0)...) // results name each file by its member's key
			return
		}
		if rp == nil || s.repos[rp.ID] == nil {
			return
		}
		n.Repos = []int64{rp.ID}
		if _, aliased := h.opts.Aliases[value]; aliased && n.Op == aql.OpEq {
			s.keys[rp.ID] = value // results name the repository as the client did
		}
	})
	return s, leafErr
}

// scan reads the files the query selects that the caller may see, skipping the first offset of them, and returns
// up to limit of them, with more reporting whether there were others past them, and cut whether the scan stopped at
// its bound (see scanWindow) before it knew. keep, if not nil, drops the rows whose path it rejects, as rows the caller
// may not see are dropped. brief reads only each file's ID, repository and path (artifact.ItemQuery.Brief).
func (h *Handler) scan(ctx context.Context, st *artifact.Store, p *auth.Principal, q *aql.Query, s *searchScope,
	offset, limit int, keep func(path string) bool, brief bool) (items []artifact.Item, more, cut bool, err error) {
	ids := s.ids()
	if len(ids) == 0 {
		return nil, false, false, nil
	}
	cond, args := aql.Compile(q, 3, "$1")
	iq := artifact.ItemQuery{Repos: ids, Cond: cond, Args: args, Order: aql.SortExprs(q), Desc: q.Desc, Brief: brief}
	page1, budget := scanWindow(len(iq.Order) > 0, s.allVisible() && keep == nil, offset, limit)
	seen, scanned := 0, 0
	for {
		iq.Limit = min(page1, budget-scanned)
		page, err := st.Items(ctx, iq)
		if err != nil {
			return nil, false, false, err
		}
		if len(page) > 0 {
			iq.After = page[len(page)-1].Key
		}
		// The rows kept are moved to the front of page, in place, then page is the result (the first page) or
		// appended to it at once: an Item is large, and copying each into a second slice was a good part of the
		// time a 10,000-file result took.
		kept, full := page[:0], false
		for i := range page {
			it := &page[i]
			scanned++
			if keep != nil && !keep(it.Path) {
				continue
			}
			if !s.everywhere[it.RepositoryID] {
				ok, err := h.visible(ctx, p, s.repos[it.RepositoryID], it.Path)
				if err != nil {
					return nil, false, false, err
				}
				if !ok {
					continue
				}
			}
			if seen++; seen <= offset {
				continue
			}
			if len(items)+len(kept) == limit {
				full = true
				break
			}
			if n := len(kept); n != i {
				page[n] = *it
			}
			kept = page[:len(kept)+1]
		}
		if items == nil {
			items = kept
		} else {
			items = append(items, kept...)
		}
		if full {
			return items, true, false, nil
		}
		if len(page) < iq.Limit {
			return items, false, false, nil
		}
		if scanned >= budget {
			return items, false, true, nil
		}
	}
}

// scanWindow is how many rows scan reads per statement and in all. A caller who may see every row needs at most
// offset+limit+1 of them; otherwise up to scanSlack more may be read past rows it may not see. Without .sort, rows
// come in index order, cheaply, page by page. With .sort, every statement would sort every matching row again, so
// the whole window is read in one statement and the sort runs once; it is held in memory, so its slack is the
// smaller sortedSlack. A page is as large as the result (limit+1 rows, at least itemPage): one statement for a full
// quick search of 10,000 files instead of one per itemPage rows. The rows kept are held in any case; a page holds
// at most as many again that the caller may not see, dropped before the next.
func scanWindow(sorted, allVisible bool, offset, limit int) (page, budget int) {
	budget = offset + limit + 1
	if sorted {
		if !allVisible {
			budget += sortedSlack
		}
		return budget, budget
	}
	if !allVisible {
		budget += scanSlack
	}
	return min(max(itemPage, limit+1), budget), budget
}

// resultItem is one result, with the fields the query includes.
func resultItem(q *aql.Query, key string, it artifact.Item, props []aqlProperty) aqlItem {
	folder, name := ".", it.Path
	if i := strings.LastIndexByte(it.Path, '/'); i >= 0 {
		folder, name = it.Path[:i], it.Path[i+1:]
	}
	out := aqlItem{Repo: key, Path: folder, Name: name}
	sha256 := strings.TrimPrefix(it.Digest, "sha256:")
	for _, f := range q.Output {
		switch f {
		case "type":
			out.Type = "file"
		case "size":
			out.Size = &it.Size
		case "created":
			out.Created = stamp(it.CreatedAt)
		case "created_by":
			out.CreatedBy = &it.UploadedBy
		case "modified":
			out.Modified = stamp(it.UpdatedAt)
		case "modified_by":
			out.ModifiedBy = &it.UploadedBy
		case "updated":
			out.Updated = stamp(it.UpdatedAt)
		case "actual_md5":
			out.ActualMD5 = &it.MD5
		case "actual_sha1":
			out.ActualSHA1 = &it.SHA1
		case "original_md5":
			out.OriginalMD5 = &it.MD5
		case "original_sha1":
			out.OriginalSHA1 = &it.SHA1
		case "sha256":
			out.SHA256 = sha256
		}
	}
	if q.Properties {
		out.Properties = props // left out when the item has none, as Artifactory does
	}
	return out
}
