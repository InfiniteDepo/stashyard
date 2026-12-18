// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/artifactory/aql"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// The quick searches (ADR 0020, rollout step 6): GET api/search/artifact, gavc, prop and checksum. Each is turned
// into an AQL criteria tree and read by the same scan as POST api/search/aql, so the same rules hold: only
// repositories the caller may read are read, a repository named in repos= that the caller may not read costs and
// answers what a missing one does (nothing), files the caller's grants do not cover and folders the format hides
// fill no result, and the read is bounded by artifactory.aql.maxResults and artifactory.aql.timeout. Unlike AQL, they
// take anonymous callers, who see what anonymous read allows, as Artifactory does.

// Limits of a quick search, which builds its criteria without the AQL parser and so applies the parser's caps itself:
// at most aql.MaxPropertyCriteria property comparisons (each value of api/search/prop is one), and a bounded length
// and number of wildcards in each pattern, so a search costs no more than an AQL query of the same shape.
const (
	maxQuickQuery     = 8 << 10
	maxQuickTerms     = aql.MaxPropertyCriteria // property comparisons of api/search/prop
	maxQuickRepos     = aql.MaxCriteria
	maxQuickValue     = 1024 // bytes of one name, coordinate or property value
	maxQuickWildcards = 16   // '*' and '?' in one pattern
	maxQuickKey       = 128  // bytes of a property key, as stored (artifact_properties.key)
)

// checkValue refuses a value too long, or a pattern with too many wildcards, for what (a parameter's name).
func checkValue(what, value string) error {
	if len(value) > maxQuickValue {
		return badQuery("%s is longer than %d bytes", what, maxQuickValue)
	}
	if strings.Count(value, "*")+strings.Count(value, "?") > maxQuickWildcards {
		return badQuery("%s has more than %d wildcards", what, maxQuickWildcards)
	}
	return nil
}

// Media types of the answers, as Artifactory sends them.
const (
	mediaArtifactSearch = "application/vnd.org.jfrog.artifactory.search.ArtifactSearchResult+json"
	mediaGAVCSearch     = "application/vnd.org.jfrog.artifactory.search.GavcSearchResult+json"
	mediaPropSearch     = "application/vnd.org.jfrog.artifactory.search.MetadataSearchResult+json"
	mediaChecksumSearch = "application/vnd.org.jfrog.artifactory.search.ChecksumSearchResult+json"
)

// quickSearch is a parsed quick search: its criteria (repos= included), and for GAVC the Maven repositories it is
// limited to and the check of each file's coordinates, which the SQL criteria only narrow.
type quickSearch struct {
	criteria *aql.Node
	maven    bool
	keep     func(path string) bool
	media    string
}

// quickResult is one result: its storage URI, and with X-Result-Detail its file information and properties.
type quickResult struct {
	URI string `json:"uri"`
	*fileInfo
	Properties map[string][]string `json:"properties,omitempty"`
}

func badQuery(format string, args ...any) error {
	return httpx.Public(fmt.Errorf("%w: "+format, append([]any{httpx.ErrBadRequest}, args...)...))
}

func leaf(field, op string, value any) *aql.Node {
	return &aql.Node{Kind: aql.Leaf, Field: field, Op: op, Value: value}
}

func (h *Handler) artifactSearch(w http.ResponseWriter, r *http.Request, _ string) {
	h.quick(w, r, func(q map[string][]string) (*quickSearch, error) {
		name := first(q, "name")
		if name == "" {
			return nil, badQuery("name is required")
		}
		if err := checkValue("name", name); err != nil {
			return nil, err
		}
		if !strings.ContainsAny(name, "*?") {
			name = "*" + name + "*" // a name without wildcards is a substring
		}
		return &quickSearch{criteria: leaf("name", aql.OpMatch, name), media: mediaArtifactSearch}, nil
	})
}

func (h *Handler) gavcSearch(w http.ResponseWriter, r *http.Request, _ string) {
	h.quick(w, r, func(q map[string][]string) (*quickSearch, error) {
		g, a, v, c := first(q, "g"), first(q, "a"), first(q, "v"), first(q, "c")
		if g == "" && a == "" && v == "" && c == "" {
			return nil, badQuery("at least one of g, a, v and c is required")
		}
		for _, c := range []struct{ name, value string }{{"g", g}, {"a", a}, {"v", v}, {"c", c}} {
			if err := checkValue(c.name, c.value); err != nil {
				return nil, err
			}
		}
		if first(q, "specific") != "" {
			return nil, badQuery("specific is not supported: search the virtual repository's members with repos=")
		}
		// The folder <g as folders>/<a>/<v>, as far as it is known: a superset of what keep then checks exactly.
		folder := cmp.Or(strings.ReplaceAll(g, ".", "/"), "*") + "/" + cmp.Or(a, "*") + "/" + cmp.Or(v, "*")
		op := aql.OpEq
		if g == "" || a == "" || v == "" || strings.ContainsAny(g+a+v, "*?") {
			op = aql.OpMatch
		}
		criteria := &aql.Node{Kind: aql.And, Children: []*aql.Node{leaf("path", op, folder)}}
		if a != "" {
			criteria.Children = append(criteria.Children, leaf("name", aql.OpMatch, a+"-*"))
		}
		return &quickSearch{criteria: criteria, maven: true, media: mediaGAVCSearch,
			keep: func(path string) bool { return gavcMatch(path, g, a, v, c) }}, nil
	})
}

// snapshotFile matches the version in a unique snapshot's file name: <base>-<yyyyMMdd.HHmmss>-<build>.
var snapshotFile = regexp.MustCompile(`^-[0-9]{8}\.[0-9]{6}-[0-9]+`)

// gavcMatch reports whether path, a file in a Maven repository, is in the Maven layout
// (<g as folders>/<a>/<v>/<a>-<v>[-<c>].<ext>) with the given coordinates; an empty one matches any, and each may
// use * and ?. A unique snapshot's file (<a>-<base>-<timestamp>-<build>) belongs to version <base>-SNAPSHOT.
func gavcMatch(path, g, a, v, c string) bool {
	parts := strings.Split(path, "/")
	if len(parts) < 4 {
		return false
	}
	n := len(parts)
	group, artifactID, version, name := strings.Join(parts[:n-3], "."), parts[n-3], parts[n-2], parts[n-1]
	matches := func(pattern, s string) bool { return pattern == "" || aql.Match(pattern, s) }
	if !matches(g, group) || !matches(a, artifactID) || !matches(v, version) {
		return false
	}
	rest, ok := strings.CutPrefix(name, artifactID+"-")
	if !ok {
		return false
	}
	if after, ok := strings.CutPrefix(rest, version); ok {
		rest = after
	} else if base, ok := strings.CutSuffix(version, "-SNAPSHOT"); ok && strings.HasPrefix(rest, base) {
		m := snapshotFile.FindString(rest[len(base):])
		if m == "" {
			return false
		}
		rest = rest[len(base)+len(m):]
	} else {
		return false
	}
	classifier := ""
	if after, ok := strings.CutPrefix(rest, "-"); ok {
		var found bool
		if classifier, rest, found = strings.Cut(after, "."); !found || classifier == "" {
			return false
		}
		rest = "." + rest
	}
	if !strings.HasPrefix(rest, ".") || len(rest) < 2 {
		return false
	}
	return c == "" || aql.Match(c, classifier)
}

func (h *Handler) propSearch(w http.ResponseWriter, r *http.Request, _ string) {
	h.quick(w, r, func(q map[string][]string) (*quickSearch, error) {
		criteria := &aql.Node{Kind: aql.And}
		keys, terms := 0, 0 // a key with no value is one comparison
		for key, values := range q {
			if key == "repos" {
				continue
			}
			if key == "" {
				return nil, badQuery("a property key is empty")
			}
			if len(key) > maxQuickKey {
				return nil, badQuery("a property key is longer than %d bytes", maxQuickKey)
			}
			keys++
			// A key given twice is one key whose values are the union (OR) of both lists.
			var anyValue bool
			or := &aql.Node{Kind: aql.Or}
			for _, list := range values {
				if list == "" {
					anyValue = true
					continue
				}
				for _, value := range splitEscaped(list, ",") {
					if terms++; terms > maxQuickTerms {
						return nil, badQuery("at most %d property values", maxQuickTerms)
					}
					if err := checkValue("a property value", value); err != nil {
						return nil, err
					}
					or.Children = append(or.Children, &aql.Node{Kind: aql.Leaf, Property: key, Op: aql.OpEq,
						Value: unescape(value)})
				}
			}
			if anyValue {
				if len(or.Children) == 0 {
					if terms++; terms > maxQuickTerms {
						return nil, badQuery("at most %d property values", maxQuickTerms)
					}
				}
				// A key with no value matches any value of it.
				or.Children = []*aql.Node{{Kind: aql.Leaf, Property: key, Op: aql.OpMatch, Value: "*"}}
			}
			criteria.Children = append(criteria.Children, or)
		}
		if keys == 0 {
			return nil, badQuery("at least one property is required")
		}
		return &quickSearch{criteria: criteria, media: mediaPropSearch}, nil
	})
}

func (h *Handler) checksumSearch(w http.ResponseWriter, r *http.Request, _ string) {
	h.quick(w, r, func(q map[string][]string) (*quickSearch, error) {
		var given []*aql.Node
		for _, c := range []struct {
			param, field string
			n            int
		}{{"sha256", "sha256", 64}, {"sha1", "actual_sha1", 40}, {"md5", "actual_md5", 32}} {
			if _, ok := q[c.param]; !ok {
				continue
			}
			value := strings.ToLower(first(q, c.param))
			if len(q[c.param]) != 1 || !isHex(value, c.n) {
				return nil, badQuery("%s must be %d hex digits", c.param, c.n)
			}
			given = append(given, leaf(c.field, aql.OpEq, value))
		}
		if len(given) != 1 {
			return nil, badQuery("exactly one of sha256, sha1 and md5 is required")
		}
		return &quickSearch{criteria: given[0], media: mediaChecksumSearch}, nil
	})
}

func first(q map[string][]string, key string) string {
	if v := q[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// quick runs a quick search that parse builds from the query string.
func (h *Handler) quick(w http.ResponseWriter, r *http.Request, parse func(map[string][]string) (*quickSearch, error)) {
	p, err := h.opts.Auth.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(r.URL.RawQuery) > maxQuickQuery {
		h.fail(w, badQuery("the query string is longer than %d bytes", maxQuickQuery))
		return
	}
	values, err := parseQuery(r.URL.RawQuery)
	if err != nil {
		h.fail(w, err)
		return
	}
	qs, err := parse(values)
	if err != nil {
		h.fail(w, err)
		return
	}
	detail, err := resultDetail(r.Header.Values("X-Result-Detail"))
	if err != nil {
		h.fail(w, err)
		return
	}
	criteria := &aql.Node{Kind: aql.And, Children: []*aql.Node{qs.criteria}}
	if repos := first(values, "repos"); repos != "" {
		or := &aql.Node{Kind: aql.Or}
		for key := range strings.SplitSeq(repos, ",") {
			if key = strings.TrimSpace(key); key == "" {
				continue
			}
			if len(or.Children) == maxQuickRepos {
				h.fail(w, badQuery("repos names at most %d repositories", maxQuickRepos))
				return
			}
			or.Children = append(or.Children, leaf("repo", aql.OpEq, key))
		}
		if len(or.Children) > 0 {
			criteria.Children = append(criteria.Children, or)
		}
	}
	q := &aql.Query{Criteria: criteria, Properties: detail.properties}
	scope, err := h.searchScope(r, p, q)
	if err != nil {
		h.fail(w, err)
		return
	}
	if qs.maven {
		for id, rp := range scope.repos {
			if rp.Format != "maven" {
				delete(scope.repos, id)
			}
		}
	}
	limit := cmp.Or(h.opts.AQLMaxResults, defaultAQLMaxResults)
	var items []artifact.Item
	var props []artifact.ItemProperty
	var more, cut bool
	timeout := cmp.Or(h.opts.AQLTimeout, defaultAQLTimeout)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	err = h.opts.Services.Artifacts.ReadOnlySearch(ctx, timeout, func(st *artifact.Store) error {
		var err error
		if items, more, cut, err = h.scan(ctx, st, p, q, scope, 0, limit, qs.keep, !detail.info); err != nil {
			return err
		}
		if detail.properties && len(items) > 0 {
			ids := make([]int64, len(items))
			for i, it := range items {
				ids[i] = it.ID
			}
			props, err = st.ItemProperties(ctx, ids)
		}
		return err
	})
	if r.Context().Err() != nil {
		return // The client went away.
	}
	if errors.Is(err, artifact.ErrTooExpensive) || ctx.Err() != nil {
		h.fail(w, errAQLTooExpensive)
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if more || cut {
		// Artifactory's quick searches answer a cut-short result with no notice either; say so in the log, so an
		// operator asked about missing results can find it. cut is a GAVC search whose folder criteria matched many
		// files outside the coordinates: g= and a=, or repos=, narrow it.
		h.opts.Log.Info("artifactory quick search cut short", "path", r.URL.Path, "results", len(items),
			"limit", limit, "scanLimitReached", cut)
	}
	byID := map[int64]map[string][]string{}
	for _, pr := range props {
		if byID[pr.ArtifactID] == nil {
			byID[pr.ArtifactID] = map[string][]string{}
		}
		byID[pr.ArtifactID][pr.Key] = append(byID[pr.ArtifactID][pr.Key], pr.Value)
	}
	out := struct {
		Results []quickResult `json:"results"`
	}{Results: make([]quickResult, 0, len(items))}
	for _, it := range items {
		key := scope.keys[it.RepositoryID]
		res := quickResult{URI: h.storageURL(key, it.Path)}
		if detail.info {
			res.fileInfo = h.itemInfo(key, it)
		}
		if detail.properties {
			res.Properties = byID[it.ID]
		}
		out.Results = append(out.Results, res)
	}
	writeStorage(w, qs.media, out)
}

// itemInfo is a found file's information, as file info (api/storage) gives it.
func (h *Handler) itemInfo(key string, it artifact.Item) *fileInfo {
	c := checksums{SHA1: it.SHA1, MD5: it.MD5, SHA256: strings.TrimPrefix(it.Digest, "sha256:")}
	return &fileInfo{URI: h.storageURL(key, it.Path), DownloadURI: h.fileURL("", key, it.Path), Repo: key,
		Path: "/" + it.Path, Created: stamp(it.CreatedAt), CreatedBy: it.UploadedBy, LastModified: stamp(it.UpdatedAt),
		ModifiedBy: it.UploadedBy, LastUpdated: stamp(it.UpdatedAt), Size: strconv.FormatInt(it.Size, 10),
		MimeType: it.ContentType, Checksums: c, OriginalChecksums: c}
}

// detail is what X-Result-Detail asks each result to add.
type detail struct{ info, properties bool }

// resultDetail parses X-Result-Detail: a comma list of info and properties.
func resultDetail(headers []string) (detail, error) {
	var d detail
	for _, h := range headers {
		for v := range strings.SplitSeq(h, ",") {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "":
			case "info":
				d.info = true
			case "properties":
				d.properties = true
			default:
				return d, badQuery("X-Result-Detail takes info and properties, not %q", strings.TrimSpace(v))
			}
		}
	}
	return d, nil
}
