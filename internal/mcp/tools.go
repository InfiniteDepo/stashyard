// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Bounds of the tools' answers (ADR 0021: at most 100 items a page).
const (
	maxPage     = 100
	defaultPage = 50
	// maxOffset is the deepest a search pages; past it the caller narrows the query.
	maxOffset = 1000
	// scanFactor is how many rows a search reads per result it returns, so that paths hidden from the caller
	// still leave a full page; maxScan bounds the rows read.
	scanFactor = 4
	maxScan    = 4000
	// maxMetadata is the most bytes of an artifact's format metadata returned.
	maxMetadata = 64 << 10
	// maxVirtualDepth bounds nesting of virtual repositories, as the REST API does.
	maxVirtualDepth = 5
	// minQuery is the shortest search text: shorter ones match too much to be worth the scan.
	minQuery = 3
	// maxFindings is the most findings of one vulnerability decision returned.
	maxFindings = 200
)

// errNotFound is the answer for anything missing or hidden from the caller: the two are never told apart.
type errNotFound struct{ what string }

func (e errNotFound) Error() string { return e.what + " not found" }

// errInvalid is a mistake in the tool's arguments.
type errInvalid struct{ msg string }

func (e errInvalid) Error() string { return e.msg }

func invalid(format string, args ...any) error { return errInvalid{fmt.Sprintf(format, args...)} }

func repoNotFound(name string) error { return errNotFound{fmt.Sprintf("repository %q", name)} }

func pathNotFound(name, path string) error {
	return errNotFound{fmt.Sprintf("artifact %q in repository %q", path, name)}
}

var (
	yes = true
	no  = false
)

func readOnly(title string, openWorld bool) *mcp.ToolAnnotations {
	ow := &no
	if openWorld {
		ow = &yes
	}
	return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: &no, OpenWorldHint: ow}
}

// addTool registers a tool whose handler gets the caller, counts its calls, and keeps internal errors from the
// client.
func addTool[In, Out any](h *Handler, srv *mcp.Server, t *mcp.Tool, fn func(context.Context, *auth.Principal, In) (Out, error)) {
	mcp.AddTool(srv, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		var zero Out
		p, err := principal(req)
		if err != nil {
			return nil, zero, err
		}
		out, err := fn(ctx, p, in)
		outcome := "ok"
		if err != nil {
			outcome = "error"
			var nf errNotFound
			var inv errInvalid
			switch {
			case errors.As(err, &nf), errors.As(err, &inv):
			case db.Unavailable(err):
				err = errors.New("service temporarily unavailable; retry shortly")
				outcome = "internal"
			default:
				h.opts.Log.Error("mcp tool failed", "tool", t.Name, "caller", p.Name(), "err", err)
				err = errors.New("internal error")
				outcome = "internal"
			}
		}
		metrics.MCPToolCalls.WithLabelValues(t.Name, outcome).Inc()
		return nil, out, err
	})
}

func (h *Handler) addTools(srv *mcp.Server) {
	addTool(h, srv, &mcp.Tool{Name: "repositories_list", Annotations: readOnly("List repositories", false),
		Description: "List the repositories the caller may read, optionally of one format (npm, maven, docker, ...) " +
			"or kind (local, remote, virtual)."}, h.repositoriesList)
	addTool(h, srv, &mcp.Tool{Name: "artifacts_search", Annotations: readOnly("Search packages and images", false),
		Description: "Find artifacts whose path or package URL contains the query, newest first, in the repositories " +
			"the caller may read. Image tags are found as <image>/_tags/<tag>."}, h.artifactsSearch)
	addTool(h, srv, &mcp.Tool{Name: "package_versions", Annotations: readOnly("List package versions", false),
		Description: "List the stored versions of a package, by package URL without a version " +
			"(pkg:npm/lodash, pkg:maven/org.example/lib), newest first."}, h.packageVersions)
	addTool(h, srv, &mcp.Tool{Name: "image_tags", Annotations: readOnly("List image tags", false),
		Description: "List the tags of a container image in a docker repository, with the manifest digest each " +
			"names."}, h.imageTags)
	addTool(h, srv, &mcp.Tool{Name: "artifact_get", Annotations: readOnly("Get artifact metadata", true),
		Description: "Get one artifact's metadata: size, digests, content type, dates, package URL, licences, " +
			"properties, the format's own metadata (such as a package description or an image manifest's layers), " +
			"and a vulnerability summary."}, h.artifactGet)
	if h.opts.Gate != nil {
		addTool(h, srv, &mcp.Tool{Name: "vulnerabilities_for_artifact", Annotations: readOnly("Get vulnerability status", true),
			Description: "Evaluate an artifact (path) or a package version (purl) against the repository's " +
				"vulnerability policy, as a download would be: the findings, the rules it breaks, and whether a " +
				"download is blocked."}, h.vulnerabilities)
	}
}

// cursor is an opaque page position: an offset, or the last key of the previous page.
func encodeCursor(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func decodeCursor(c string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return "", invalid("cursor is not one this server gave")
	}
	return string(b), nil
}

func offsetCursor(c string) (int, error) {
	if c == "" {
		return 0, nil
	}
	s, err := decodeCursor(c)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimPrefix(s, "o:"))
	if !strings.HasPrefix(s, "o:") || err != nil || n < 0 || n > maxOffset {
		return 0, invalid("cursor is not one this server gave")
	}
	return n, nil
}

func pageSize(n int) (int, error) {
	switch {
	case n == 0:
		return defaultPage, nil
	case n < 1 || n > maxPage:
		return 0, invalid("limit must be 1-%d", maxPage)
	}
	return n, nil
}

// page cuts items at offset, at most limit of them, and returns the next cursor if more remain.
func page[T any](items []T, offset, limit int) ([]T, string) {
	if offset >= len(items) {
		return []T{}, ""
	}
	items = items[offset:]
	if len(items) <= limit {
		return items, ""
	}
	if offset+limit > maxOffset {
		return items[:limit], ""
	}
	return items[:limit], encodeCursor("o:" + strconv.Itoa(offset+limit))
}

// readable returns the caller's repositories, other than virtual ones unless virtual is set, that keep: whether
// each needs a check per path.
func (h *Handler) readable(ctx context.Context, p *auth.Principal, virtual bool, keep func(*repo.Repository) bool) ([]*repo.Repository, map[int64]bool, error) {
	all, err := h.opts.Repos.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	var out []*repo.Repository
	checked := map[int64]bool{}
	for _, rp := range all {
		if (!virtual && rp.Kind == repo.Virtual) || (keep != nil && !keep(rp)) {
			continue
		}
		if ok, err := h.opts.Access.Allowed(ctx, p, rp, "", auth.Read); err != nil {
			return nil, nil, err
		} else if !ok {
			continue
		}
		everywhere, err := h.opts.Access.AllowedEverywhere(ctx, p, rp, auth.Read)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, rp)
		checked[rp.ID] = !everywhere
	}
	return out, checked, nil
}

// repository returns the named repository if the caller may read something in it; a missing one and a hidden one
// give the same error.
func (h *Handler) repository(ctx context.Context, p *auth.Principal, name string) (*repo.Repository, error) {
	if name == "" {
		return nil, invalid("repository is required")
	}
	rp, err := h.opts.Repos.Get(ctx, name)
	if errors.Is(err, repo.ErrNotFound) {
		return nil, repoNotFound(name)
	}
	if err != nil {
		return nil, err
	}
	if ok, err := h.opts.Access.Allowed(ctx, p, rp, "", auth.Read); err != nil {
		return nil, err
	} else if !ok {
		return nil, repoNotFound(name)
	}
	return rp, nil
}

// pathReadable reports whether the caller may read path in rp.
func (h *Handler) pathReadable(ctx context.Context, p *auth.Principal, rp *repo.Repository, path string) (bool, error) {
	return h.opts.Access.Allowed(ctx, p, rp, path, auth.Read)
}

type repositoriesIn struct {
	Format string `json:"format,omitempty" jsonschema:"only repositories of this format, such as npm or docker"`
	Kind   string `json:"kind,omitempty" jsonschema:"only repositories of this kind: local, remote or virtual"`
	Cursor string `json:"cursor,omitempty" jsonschema:"nextCursor of the previous page"`
	Limit  int    `json:"limit,omitempty" jsonschema:"at most this many, 1-100 (default 50)"`
}

type repositoryOut struct {
	Name        string `json:"name"`
	Format      string `json:"format"`
	Kind        string `json:"kind"`
	Description string `json:"description,omitempty"`
}

type repositoriesOut struct {
	Repositories []repositoryOut `json:"repositories"`
	NextCursor   string          `json:"nextCursor,omitempty"`
}

func (h *Handler) repositoriesList(ctx context.Context, p *auth.Principal, in repositoriesIn) (repositoriesOut, error) {
	limit, err := pageSize(in.Limit)
	if err != nil {
		return repositoriesOut{}, err
	}
	offset, err := offsetCursor(in.Cursor)
	if err != nil {
		return repositoriesOut{}, err
	}
	rps, _, err := h.readable(ctx, p, true, func(rp *repo.Repository) bool {
		return (in.Format == "" || rp.Format == in.Format) && (in.Kind == "" || string(rp.Kind) == in.Kind)
	})
	if err != nil {
		return repositoriesOut{}, err
	}
	all := make([]repositoryOut, 0, len(rps))
	for _, rp := range rps {
		all = append(all, repositoryOut{Name: rp.Name, Format: rp.Format, Kind: string(rp.Kind), Description: rp.Description})
	}
	var out repositoriesOut
	out.Repositories, out.NextCursor = page(all, offset, limit)
	return out, nil
}

type searchIn struct {
	Query      string   `json:"query,omitempty" jsonschema:"text the path or package URL contains, at least 3 characters"`
	Repository string   `json:"repository,omitempty" jsonschema:"only this repository"`
	Format     string   `json:"format,omitempty" jsonschema:"only repositories of this format"`
	Properties []string `json:"properties,omitempty" jsonschema:"properties the artifact has: key=value, or key for any value"`
	Cursor     string   `json:"cursor,omitempty" jsonschema:"nextCursor of the previous page"`
	Limit      int      `json:"limit,omitempty" jsonschema:"at most this many, 1-100 (default 50)"`
}

type searchHit struct {
	Repository string    `json:"repository"`
	Format     string    `json:"format"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	UpdatedAt  time.Time `json:"updatedAt"`
	PURL       string    `json:"purl,omitempty"`
}

type searchOut struct {
	Results    []searchHit `json:"results"`
	NextCursor string      `json:"nextCursor,omitempty"`
}

// search runs a search over the caller's repositories and returns the hits they may read, at most want of them.
func (h *Handler) search(ctx context.Context, p *auth.Principal, rps []*repo.Repository, checked map[int64]bool,
	q string, props []artifact.PropertyMatch, want int) ([]searchHit, error) {
	ids, byID := repoIDs(rps)
	if len(ids) == 0 {
		return []searchHit{}, nil
	}
	hits, err := h.opts.Artifacts.Search(ctx, ids, q, props, min(want*scanFactor, maxScan))
	if err != nil {
		return nil, err
	}
	return h.visible(ctx, p, byID, checked, hits, want)
}

func repoIDs(rps []*repo.Repository) ([]int64, map[int64]*repo.Repository) {
	byID := make(map[int64]*repo.Repository, len(rps))
	ids := make([]int64, 0, len(rps))
	for _, rp := range rps {
		byID[rp.ID] = rp
		ids = append(ids, rp.ID)
	}
	return ids, byID
}

// visible keeps the hits the caller may read, at most want of them.
func (h *Handler) visible(ctx context.Context, p *auth.Principal, byID map[int64]*repo.Repository, checked map[int64]bool,
	hits []artifact.SearchHit, want int) ([]searchHit, error) {
	out := []searchHit{}
	for _, hit := range hits {
		rp := byID[hit.RepositoryID]
		if rp == nil || format.Hidden(rp.Format, hit.Path) {
			continue
		}
		if checked[rp.ID] {
			if ok, err := h.pathReadable(ctx, p, rp, hit.Path); err != nil {
				return nil, err
			} else if !ok {
				continue
			}
		}
		out = append(out, searchHit{Repository: rp.Name, Format: rp.Format, Path: hit.Path, Size: hit.Size,
			UpdatedAt: hit.UpdatedAt, PURL: hit.PURL})
		if len(out) == want {
			break
		}
	}
	return out, nil
}

func (h *Handler) artifactsSearch(ctx context.Context, p *auth.Principal, in searchIn) (searchOut, error) {
	limit, err := pageSize(in.Limit)
	if err != nil {
		return searchOut{}, err
	}
	offset, err := offsetCursor(in.Cursor)
	if err != nil {
		return searchOut{}, err
	}
	q := strings.TrimSpace(in.Query)
	if len(in.Properties) > 16 {
		return searchOut{}, invalid("at most 16 properties")
	}
	var props []artifact.PropertyMatch
	for _, s := range in.Properties {
		m, err := artifact.ParsePropertyMatch(s)
		if err != nil {
			return searchOut{}, invalid("properties: %v", err)
		}
		props = append(props, m)
	}
	exact := slices.ContainsFunc(props, func(m artifact.PropertyMatch) bool { return !m.Any })
	if len(q) < minQuery && (q != "" || !exact) {
		return searchOut{}, invalid("query must be at least %d characters, or give a property as key=value", minQuery)
	}
	if len(q) > 256 {
		return searchOut{}, invalid("query must be at most 256 bytes")
	}
	rps, checked, err := h.readable(ctx, p, false, func(rp *repo.Repository) bool {
		return (in.Repository == "" || rp.Name == in.Repository) && (in.Format == "" || rp.Format == in.Format)
	})
	if err != nil {
		return searchOut{}, err
	}
	hits, err := h.search(ctx, p, rps, checked, q, props, offset+limit+1)
	if err != nil {
		return searchOut{}, err
	}
	var out searchOut
	out.Results, out.NextCursor = page(hits, offset, limit)
	return out, nil
}

type versionsIn struct {
	PURL       string `json:"purl" jsonschema:"the package URL without a version, such as pkg:npm/lodash"`
	Repository string `json:"repository,omitempty" jsonschema:"only this repository"`
	Cursor     string `json:"cursor,omitempty" jsonschema:"nextCursor of the previous page"`
	Limit      int    `json:"limit,omitempty" jsonschema:"at most this many versions, 1-100 (default 50)"`
}

type version struct {
	Version      string    `json:"version"`
	PURL         string    `json:"purl"`
	Repositories []string  `json:"repositories"`
	Files        int       `json:"files"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type versionsOut struct {
	Package    string    `json:"package"`
	Versions   []version `json:"versions"`
	NextCursor string    `json:"nextCursor,omitempty"`
	// Truncated says the package has more files than one answer reads: versions only in older files are missing.
	Truncated bool `json:"truncated,omitempty"`
}

func (h *Handler) packageVersions(ctx context.Context, p *auth.Principal, in versionsIn) (versionsOut, error) {
	limit, err := pageSize(in.Limit)
	if err != nil {
		return versionsOut{}, err
	}
	offset, err := offsetCursor(in.Cursor)
	if err != nil {
		return versionsOut{}, err
	}
	pkg := strings.TrimSpace(in.PURL)
	if !strings.HasPrefix(pkg, "pkg:") || !strings.Contains(pkg, "/") || strings.ContainsAny(pkg, "@?#") || len(pkg) > 256 {
		return versionsOut{}, invalid("purl must be a package URL without a version, such as pkg:npm/lodash")
	}
	rps, checked, err := h.readable(ctx, p, false, func(rp *repo.Repository) bool {
		return in.Repository == "" || rp.Name == in.Repository
	})
	if err != nil {
		return versionsOut{}, err
	}
	prefix := pkg + "@"
	out := versionsOut{Package: pkg, Versions: []version{}}
	ids, byID := repoIDs(rps)
	if len(ids) == 0 {
		return out, nil
	}
	// The newest maxScan files of the package; past them the answer is cut, and says so.
	rows, err := h.opts.Artifacts.ByPURLPrefix(ctx, ids, prefix, maxScan+1)
	if err != nil {
		return versionsOut{}, err
	}
	if len(rows) > maxScan {
		rows, out.Truncated = rows[:maxScan], true
	}
	hits, err := h.visible(ctx, p, byID, checked, rows, maxScan)
	if err != nil {
		return versionsOut{}, err
	}
	var all []version
	at := map[string]int{}
	for _, hit := range hits {
		v, _, _ := strings.Cut(strings.TrimPrefix(hit.PURL, prefix), "?")
		v, _, _ = strings.Cut(v, "#")
		i, ok := at[v]
		if !ok {
			i = len(all)
			at[v] = i
			all = append(all, version{Version: v, PURL: prefix + v, Repositories: []string{}, UpdatedAt: hit.UpdatedAt})
		}
		all[i].Files++
		if !slices.Contains(all[i].Repositories, hit.Repository) {
			all[i].Repositories = append(all[i].Repositories, hit.Repository)
		}
	}
	if all != nil {
		out.Versions, out.NextCursor = page(all, offset, limit)
	}
	return out, nil
}

type tagsIn struct {
	Repository string `json:"repository" jsonschema:"a docker repository"`
	Image      string `json:"image" jsonschema:"the image name within it, such as team/app"`
	Cursor     string `json:"cursor,omitempty" jsonschema:"nextCursor of the previous page"`
	Limit      int    `json:"limit,omitempty" jsonschema:"at most this many tags, 1-100 (default 50)"`
}

type tag struct {
	Tag        string    `json:"tag"`
	Digest     string    `json:"digest"`
	MediaType  string    `json:"mediaType,omitempty"`
	Repository string    `json:"repository"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

type tagsOut struct {
	Repository string `json:"repository"`
	Image      string `json:"image"`
	Tags       []tag  `json:"tags"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// The folders of an image (internal/formats/docker): tags, manifests and blobs.
const (
	tagDir      = "/_tags/"
	manifestDir = "/_manifests/"
	blobDir     = "/_blobs/"
)

// tagBatch is how many rows image_tags reads at a time from one repository.
const tagBatch = 200

// dockerImage returns the image a docker repository's path belongs to, or "" for none.
func dockerImage(path string) string {
	for _, dir := range []string{tagDir, manifestDir, blobDir} {
		if image, _, ok := strings.Cut(path, dir); ok {
			return image
		}
	}
	return ""
}

// hostedLocally reports whether a local member of the virtual docker repository rp (or of a virtual member, nested)
// holds a tag or manifest of image, whatever the caller may read: then a pull resolves the image from local members
// only, and so do these tools (as internal/formats/docker does).
func (h *Handler) hostedLocally(ctx context.Context, rp *repo.Repository, image string, depth int) (bool, error) {
	if depth >= maxVirtualDepth {
		return false, nil
	}
	for _, name := range rp.Virtual.Members {
		m, err := h.opts.Repos.Get(ctx, name)
		if errors.Is(err, repo.ErrNotFound) || (err == nil && m.Format != rp.Format) {
			continue
		} else if err != nil {
			return false, err
		}
		switch m.Kind {
		case repo.Local:
			for _, dir := range []string{tagDir, manifestDir} {
				if page, err := h.opts.Artifacts.ListByteOrder(ctx, m.ID, image+dir, "", 1); err != nil || len(page) > 0 {
					return len(page) > 0, err
				}
			}
		case repo.Virtual:
			if ok, err := h.hostedLocally(ctx, m, image, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// members calls fn, in order, for the members of the virtual repository rp that a download of path would consult:
// those of rp's format that the caller may read at path, and, for a docker image that a local member hosts, no
// remote ones. fn returns whether to stop.
func (h *Handler) members(ctx context.Context, p *auth.Principal, rp *repo.Repository, image, path string, depth int,
	localOnly bool, fn func(m *repo.Repository, localOnly bool) (bool, error)) error {
	if depth >= maxVirtualDepth {
		return nil
	}
	if rp.Format == "docker" && image != "" && !localOnly {
		var err error
		if localOnly, err = h.hostedLocally(ctx, rp, image, depth); err != nil {
			return err
		}
	}
	for _, name := range rp.Virtual.Members {
		m, err := h.opts.Repos.Get(ctx, name)
		if errors.Is(err, repo.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if m.Format != rp.Format || (localOnly && m.Kind == repo.Remote) {
			continue
		}
		if ok, err := h.pathReadable(ctx, p, m, path); err != nil {
			return err
		} else if !ok {
			continue
		}
		if stop, err := fn(m, localOnly); stop || err != nil {
			return err
		}
	}
	return nil
}

func (h *Handler) imageTags(ctx context.Context, p *auth.Principal, in tagsIn) (tagsOut, error) {
	limit, err := pageSize(in.Limit)
	if err != nil {
		return tagsOut{}, err
	}
	image := strings.Trim(in.Image, "/")
	if image == "" || artifact.ValidatePath(image+tagDir+"x") != nil {
		return tagsOut{}, invalid("image must be an image name, such as team/app")
	}
	after := ""
	if in.Cursor != "" {
		s, err := decodeCursor(in.Cursor)
		if err != nil {
			return tagsOut{}, err
		}
		var ok bool
		if after, ok = strings.CutPrefix(s, "t:"); !ok {
			return tagsOut{}, invalid("cursor is not one this server gave")
		}
	}
	rp, err := h.repository(ctx, p, in.Repository)
	if err != nil {
		return tagsOut{}, err
	}
	if rp.Format != "docker" {
		return tagsOut{}, invalid("repository %q is not a docker repository", rp.Name)
	}
	prefix := image + tagDir
	afterPath := ""
	if after != "" {
		afterPath = prefix + after
	}
	seen := map[string]bool{}
	var tags []tag
	// bound is the last tag read from a repository whose scan stopped at the row budget: tags past it are not known
	// yet, so the page ends there.
	bound, scanned := "", 0
	// Each repository gives its first limit+1 tags past the cursor that the caller may read; merged, the first
	// limit+1 of them are the page and whether another follows. A virtual repository's tags are its members' (the
	// first member's wins).
	var walk func(rp *repo.Repository, depth int, localOnly bool) error
	walk = func(rp *repo.Repository, depth int, localOnly bool) error {
		switch {
		case rp.Kind == repo.Virtual:
			return h.members(ctx, p, rp, image, image+"/_tags", depth, localOnly, func(m *repo.Repository, localOnly bool) (bool, error) {
				return false, walk(m, depth+1, localOnly)
			})
		case rp.Kind == repo.Remote && localOnly:
			return nil
		}
		kept, from := 0, afterPath
		for first := true; kept <= limit; first = false {
			// The first batch of each repository is always read, so a page always gets past the cursor.
			n := tagBatch
			if !first {
				n = min(n, maxScan-scanned)
			}
			if n <= 0 {
				if bound == "" || strings.TrimPrefix(from, prefix) < bound {
					bound = strings.TrimPrefix(from, prefix)
				}
				return nil
			}
			arts, err := h.opts.Artifacts.ListByteOrder(ctx, rp.ID, prefix, from, n)
			if err != nil {
				return err
			}
			scanned += len(arts)
			for _, a := range arts {
				from = a.Path
				name := strings.TrimPrefix(a.Path, prefix)
				if strings.Contains(name, "/") {
					continue
				}
				if ok, err := h.pathReadable(ctx, p, rp, a.Path); err != nil {
					return err
				} else if !ok {
					continue
				}
				kept++
				if !seen[name] {
					var meta struct{ Digest, MediaType string }
					_ = json.Unmarshal(a.Metadata, &meta)
					seen[name] = true
					tags = append(tags, tag{Tag: name, Digest: meta.Digest, MediaType: meta.MediaType, Repository: rp.Name,
						UpdatedAt: a.UpdatedAt})
				}
				if kept > limit {
					break
				}
			}
			if len(arts) < n {
				return nil
			}
		}
		return nil
	}
	if err := walk(rp, 0, false); err != nil {
		return tagsOut{}, err
	}
	slices.SortFunc(tags, func(a, b tag) int { return strings.Compare(a.Tag, b.Tag) })
	out := tagsOut{Repository: rp.Name, Image: image, Tags: []tag{}}
	for _, t := range tags {
		if bound != "" && t.Tag > bound {
			break
		}
		if len(out.Tags) == limit {
			out.NextCursor = encodeCursor("t:" + out.Tags[limit-1].Tag)
			return out, nil
		}
		out.Tags = append(out.Tags, t)
	}
	if bound != "" {
		// Unread rows remain: the next page starts after the last one read, even if this one has fewer tags.
		out.NextCursor = encodeCursor("t:" + bound)
	}
	return out, nil
}

// find looks up a stored artifact in rp, or in the members of a virtual repository, as a download resolves it, and
// returns it with the repository holding it. It never contacts an upstream.
func (h *Handler) find(ctx context.Context, p *auth.Principal, rp *repo.Repository, path string, depth int, localOnly bool) (*artifact.Artifact, *repo.Repository, error) {
	switch {
	case rp.Kind == repo.Remote && localOnly:
		return nil, nil, nil
	case rp.Kind != repo.Virtual:
		a, err := h.opts.Artifacts.Get(ctx, rp.ID, path)
		if errors.Is(err, artifact.ErrNotFound) {
			return nil, nil, nil
		}
		return a, rp, err
	}
	var found *artifact.Artifact
	var holder *repo.Repository
	err := h.members(ctx, p, rp, dockerImage(path), path, depth, localOnly, func(m *repo.Repository, localOnly bool) (bool, error) {
		var err error
		found, holder, err = h.find(ctx, p, m, path, depth+1, localOnly)
		return found != nil, err
	})
	return found, holder, err
}

// artifactIn names one artifact.
type artifactIn struct {
	Repository string `json:"repository" jsonschema:"the repository, which may be virtual"`
	Path       string `json:"path" jsonschema:"the artifact's path in the repository, as artifacts_search gives it"`
}

func (h *Handler) artifactAt(ctx context.Context, p *auth.Principal, in artifactIn) (*artifact.Artifact, *repo.Repository, *repo.Repository, error) {
	path := strings.TrimPrefix(in.Path, "/")
	if err := artifact.ValidatePath(path); err != nil {
		return nil, nil, nil, invalid("path: %v", err)
	}
	rp, err := h.repository(ctx, p, in.Repository)
	if err != nil {
		return nil, nil, nil, err
	}
	if ok, err := h.pathReadable(ctx, p, rp, path); err != nil {
		return nil, nil, nil, err
	} else if !ok {
		return nil, nil, nil, pathNotFound(rp.Name, path)
	}
	a, holder, err := h.find(ctx, p, rp, path, 0, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if a == nil {
		return nil, nil, nil, pathNotFound(rp.Name, path)
	}
	return a, rp, holder, nil
}

type vulnSummary struct {
	Mode     string `json:"mode"`
	Findings int    `json:"findings"`
	Failed   bool   `json:"failed"`
	Blocked  bool   `json:"blocked"`
}

type artifactOut struct {
	Repository       string            `json:"repository"`
	Path             string            `json:"path"`
	Size             int64             `json:"size"`
	Digest           string            `json:"digest"`
	SHA1             string            `json:"sha1,omitempty"`
	MD5              string            `json:"md5,omitempty"`
	ContentType      string            `json:"contentType"`
	CreatedAt        time.Time         `json:"createdAt"`
	UpdatedAt        time.Time         `json:"updatedAt"`
	LastDownloadedAt *time.Time        `json:"lastDownloadedAt,omitempty"`
	DownloadCount    int64             `json:"downloadCount"`
	PURL             string            `json:"purl,omitempty"`
	Licenses         []string          `json:"licenses,omitempty"`
	PublishedAt      *time.Time        `json:"publishedAt,omitempty"`
	LegalHold        bool              `json:"legalHold,omitempty"`
	UploadedBy       string            `json:"uploadedBy,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
	// Metadata is what the format records, as the publisher wrote it.
	Metadata          any          `json:"untrustedMetadata,omitempty"`
	MetadataTruncated bool         `json:"metadataTruncated,omitempty"`
	Vulnerabilities   *vulnSummary `json:"vulnerabilities,omitempty"`
}

func (h *Handler) artifactGet(ctx context.Context, p *auth.Principal, in artifactIn) (*artifactOut, error) {
	a, rp, holder, err := h.artifactAt(ctx, p, in)
	if err != nil {
		return nil, err
	}
	out := &artifactOut{Repository: holder.Name, Path: a.Path, Size: a.Size, Digest: a.Digest, ContentType: a.ContentType,
		CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt, LastDownloadedAt: a.LastDownloadedAt, DownloadCount: a.DownloadCount,
		PURL: a.PURL, Licenses: a.Licenses, PublishedAt: a.PublishedAt, LegalHold: a.LegalHold, UploadedBy: a.UploadedBy}
	if out.Properties, err = h.opts.Artifacts.Properties(ctx, a.ID); err != nil {
		return nil, err
	}
	if h.opts.Checksums != nil {
		if out.SHA1, out.MD5, err = h.opts.Checksums(ctx, a.Digest); err != nil {
			return nil, err
		}
	}
	if len(a.Metadata) > maxMetadata {
		out.MetadataTruncated = true
	} else if len(a.Metadata) > 0 {
		if err := json.Unmarshal(a.Metadata, &out.Metadata); err != nil {
			return nil, err
		}
	}
	if h.opts.Gate != nil {
		d, err := h.opts.Gate.Evaluate(ctx, rp, vuln.SubjectOf(rp, a))
		if err != nil {
			return nil, err
		}
		out.Vulnerabilities = &vulnSummary{Mode: d.Mode, Findings: len(d.Findings), Failed: d.Failed, Blocked: d.Blocked}
	}
	return out, nil
}

type vulnIn struct {
	Repository string `json:"repository" jsonschema:"the repository whose policy applies, which may be virtual"`
	Path       string `json:"path,omitempty" jsonschema:"an artifact's path; give path or purl"`
	PURL       string `json:"purl,omitempty" jsonschema:"a package version's URL, such as pkg:npm/lodash@4.17.20; give path or purl"`
}

type vulnOut struct {
	*vuln.Decision
	// FindingsTruncated says Findings were cut to the first 200.
	FindingsTruncated bool `json:"findingsTruncated,omitempty"`
}

func (h *Handler) vulnerabilities(ctx context.Context, p *auth.Principal, in vulnIn) (vulnOut, error) {
	if (in.Path == "") == (in.PURL == "") {
		return vulnOut{}, invalid("give path or purl")
	}
	var rp *repo.Repository
	var subject vuln.Subject
	if in.PURL != "" {
		var err error
		if rp, err = h.repository(ctx, p, in.Repository); err != nil {
			return vulnOut{}, err
		}
		pkg, err := vuln.ParsePURL(in.PURL)
		if err != nil {
			return vulnOut{}, invalid("purl: %v", err)
		}
		subject = vuln.Subject{Repository: rp.Name, Package: &pkg}
	} else {
		a, policyRepo, _, err := h.artifactAt(ctx, p, artifactIn{Repository: in.Repository, Path: in.Path})
		if err != nil {
			return vulnOut{}, err
		}
		rp, subject = policyRepo, vuln.SubjectOf(policyRepo, a)
	}
	d, err := h.opts.Gate.Evaluate(ctx, rp, subject)
	if err != nil {
		return vulnOut{}, err
	}
	out := vulnOut{Decision: d}
	if len(d.Findings) > maxFindings {
		c := *d
		c.Findings = d.Findings[:maxFindings]
		out.Decision, out.FindingsTruncated = &c, true
	}
	return out, nil
}
