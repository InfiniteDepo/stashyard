// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// cacheSuffix names a remote repository's cached content, as Artifactory does: <remote>-cache.
const cacheSuffix = "-cache"

// resolve finds the repository an Artifactory key names: an alias (exact match), else a repository of that name,
// else, for <name>-cache, the remote repository <name> (only if no repository is really called <name>-cache). A key
// that is no valid repository name and no alias names nothing. It returns nil for a key that names nothing.
//
// It also returns pad: the names whose lookup a key of the same shape that names nothing would cost and this one did
// not. While the store's set of names is current, it looks up in the database each valid name it does not know
// (repo.Store.Get) and answers the others from memory; a key naming nothing looks up the name it stands for and, for
// <name>-cache, <name> too. A caller that answers as if the key named nothing makes these lookups (repo.Store.Exists),
// so that answer takes as long whatever exists: a hidden repository, <name>-cache of a local or virtual <name>, an
// alias ending in -cache.
func (h *Handler) resolve(ctx context.Context, key string) (rp *repo.Repository, pad []string, err error) {
	name, aliased := h.opts.Aliases[key]
	if !aliased {
		name = key
	}
	// What a key naming nothing costs depends only on the key: the name it stands for, and <name> for <name>-cache
	// (for an alias too, which does not stand for <name>, so that it cannot be told from a key that names nothing).
	base, suffixed := strings.CutSuffix(key, cacheSuffix)
	suffixed = suffixed && base != ""
	if repo.ValidName(name) {
		pad = append(pad, name)
	}
	if suffixed && repo.ValidName(base) {
		pad = append(pad, base)
	}
	// The store answers a name that is not a valid one as missing at once, as it does a name no repository has; the
	// lookup is made anyway, so every key takes the same steps.
	rp, err = h.get(ctx, name)
	if err == nil {
		return rp, pad, nil
	}
	if !errors.Is(err, repo.ErrNotFound) {
		return nil, nil, err
	}
	pad = slices.DeleteFunc(pad, func(n string) bool { return n == name }) // looked up in the database
	if suffixed && !aliased {
		rp, err := h.get(ctx, base)
		if err == nil && rp.Kind == repo.Remote {
			return rp, pad, nil
		}
		if err != nil && !errors.Is(err, repo.ErrNotFound) {
			return nil, nil, err
		}
		if err != nil {
			pad = slices.DeleteFunc(pad, func(n string) bool { return n == base })
		}
	}
	return nil, pad, nil
}

// lookUp makes the lookups pad names (see resolve), for an answer as if the key named nothing.
func (h *Handler) lookUp(ctx context.Context, pad []string) error {
	for _, name := range pad {
		if _, err := h.exists(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// readable resolves key and checks that the caller may read it. A repository that does not exist and one the caller
// may not read both give nil: the caller then answers notFound, the same for both, byte for byte. Both take the same
// steps: the same lookups, a permission check (against a stand-in for a missing repository), and one database round
// trip. While the store's set of repository names is current, a valid name outside it costs the store one lookup of
// the name (it may have been created on another node a moment ago), and an existing one is answered from memory, so
// a hidden repository takes that same lookup here. When the set is read again (after a change, or every 30
// seconds), the lookup that reads it waits for that one query, whichever name it asked for. Only while the set
// cannot be read at all do lookups read the database for each whole definition, and then a hidden repository's
// answer takes one round trip longer than a missing one's. A key that is no valid name is answered without any round
// trip: that tells only that the name is not valid, which anyone can check.
func (h *Handler) readable(r *http.Request, p *auth.Principal, key string) (*repo.Repository, error) {
	return h.readableAt(r, p, key, "")
}

// readableAt is readable for a path in the repository (the repository itself for ""): a grant limited to other
// paths, or a folder the format hides, makes it unreadable too.
func (h *Handler) readableAt(r *http.Request, p *auth.Principal, key, path string) (*repo.Repository, error) {
	rp, pad, err := h.resolve(r.Context(), key)
	if err != nil {
		return nil, err
	}
	return h.readableResolved(r, p, key, path, rp, pad)
}

// readableResolved is readableAt for a key resolve already looked up (rp and pad are its results), so a caller
// checking many paths of one key resolves it once.
func (h *Handler) readableResolved(r *http.Request, p *auth.Principal, key, path string, rp *repo.Repository,
	pad []string) (*repo.Repository, error) {
	target := rp
	if target == nil {
		target = &repo.Repository{Name: key}
	}
	ok, err := h.allowed(r.Context(), p, target, path, auth.Read)
	if err != nil {
		return nil, err
	}
	if rp == nil || !ok || format.Hidden(rp.Format, path) {
		// The lookups a key naming nothing costs that this one did not (resolve), so that a hidden repository and a
		// name naming nothing take the same time.
		return nil, h.lookUp(r.Context(), pad)
	}
	return rp, nil
}

// cacheKey reports whether key named rp as <remote>-cache, its cached content.
func (h *Handler) cacheKey(key string, rp *repo.Repository) bool {
	_, aliased := h.opts.Aliases[key]
	return !aliased && rp.Name != key
}

// notFound is the answer for a repository that does not exist and for one the caller may not read: 401 with
// WWW-Authenticate to an anonymous caller, so clients send credentials, and 404 to others. It depends only on the
// caller: not even the key is echoed, so the bodies are byte for byte the same.
func (h *Handler) notFound(w http.ResponseWriter, p *auth.Principal) {
	if p.Anonymous() {
		h.fail(w, auth.ErrUnauthenticated)
		return
	}
	h.fail(w, repo.ErrNotFound)
}

// packageType is the Artifactory package type of a format (jfrog-client-go's list, ADR 0020); formats Artifactory
// has no type for report their own names.
func packageType(format string) string {
	switch format {
	case "apt":
		return "debian"
	case "apk":
		return "alpine"
	case "rubygems":
		return "gems"
	}
	return format
}

// listPackageType is a package type as the repository list spells it, capitalised ("Maven", "Generic").
func listPackageType(format string) string {
	t := packageType(format)
	if t == "gitlfs" {
		return "GitLfs"
	}
	return strings.ToUpper(t[:1]) + t[1:]
}

// matchesPackageType reports whether a format matches a packageType filter: its own type, case-insensitively, and
// gradle for Maven repositories.
func matchesPackageType(format, want string) bool {
	want = strings.ToLower(want)
	return want == packageType(format) || (format == "maven" && want == "gradle")
}

// rclass is a kind as Artifactory names it: local, remote or virtual.
func rclass(k repo.Kind) string { return string(k) }

// upstreamURL is a remote's upstream URL without credentials or a query (which may hold a token).
func upstreamURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
	return u.String()
}

// repositoryItem is an entry of GET api/repositories.
type repositoryItem struct {
	Key         string `json:"key"`
	Type        string `json:"type"`
	Description string `json:"description"`
	URL         string `json:"url"`
	PackageType string `json:"packageType"`
}

// listRepositories is GET api/repositories[?type=&packageType=&limit=&offset=]: the repositories the caller may
// read, by name. A remote's cache is addressed as <remote>-cache where a key is taken, and listed as the remote.
func (h *Handler) listRepositories(w http.ResponseWriter, r *http.Request, _ string) {
	p, err := h.opts.Auth.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	q := r.URL.Query()
	limit, offset, paged, err := page(q)
	if err != nil {
		h.fail(w, err)
		return
	}
	all, err := h.opts.Repos.List(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	kind, pkg := strings.ToLower(q.Get("type")), q.Get("packageType")
	out := []repositoryItem{}
	for _, rp := range all {
		if kind != "" && kind != rclass(rp.Kind) || pkg != "" && !matchesPackageType(rp.Format, pkg) {
			continue
		}
		ok, err := h.allowed(r.Context(), p, rp, "", auth.Read)
		if err != nil {
			h.fail(w, err)
			return
		}
		if !ok {
			continue
		}
		out = append(out, repositoryItem{Key: rp.Name, Type: strings.ToUpper(rclass(rp.Kind)),
			Description: rp.Description, URL: h.opts.PublicURL + Prefix + "/" + rp.Name,
			PackageType: listPackageType(rp.Format)})
	}
	if paged {
		w.Header().Set("X-Total-Count", strconv.Itoa(len(out)))
		w.Header().Set("X-Result-Offset", strconv.Itoa(offset))
		w.Header().Set("X-Result-Limit", strconv.Itoa(limit))
		out = out[min(offset, len(out)):min(offset+limit, len(out))]
	}
	httpx.JSON(w, http.StatusOK, out)
}

// page reads limit and offset as Artifactory does: limit 1-1000, and offset only with a limit.
func page(q url.Values) (limit, offset int, paged bool, err error) {
	if !q.Has("limit") {
		if q.Has("offset") {
			return 0, 0, false, fmt.Errorf("%w: offset requires limit", httpx.ErrBadRequest)
		}
		return 0, 0, false, nil
	}
	limit, err = strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 1 || limit > 1000 {
		return 0, 0, false, fmt.Errorf("%w: limit must be between 1 and 1000", httpx.ErrBadRequest)
	}
	if q.Has("offset") {
		offset, err = strconv.Atoi(q.Get("offset"))
		if err != nil || offset < 0 {
			return 0, 0, false, fmt.Errorf("%w: offset must be 0 or more", httpx.ErrBadRequest)
		}
	}
	return limit, offset, true, nil
}

// repositoryConfig is GET api/repositories/<key>: a minimal configuration, never credentials.
type repositoryConfig struct {
	Key                   string   `json:"key"`
	RClass                string   `json:"rclass"`
	PackageType           string   `json:"packageType"`
	Description           string   `json:"description"`
	URL                   string   `json:"url,omitempty"`
	Repositories          []string `json:"repositories,omitempty"`
	DefaultDeploymentRepo string   `json:"defaultDeploymentRepo,omitempty"`
}

// mediaTypes are Artifactory's content types of a repository configuration, by kind.
var mediaTypes = map[repo.Kind]string{
	repo.Local:   "application/vnd.org.jfrog.artifactory.repositories.LocalRepositoryConfiguration+json",
	repo.Remote:  "application/vnd.org.jfrog.artifactory.repositories.RemoteRepositoryConfiguration+json",
	repo.Virtual: "application/vnd.org.jfrog.artifactory.repositories.VirtualRepositoryConfiguration+json",
}

// getRepository answers GET api/repositories/<key>, under the key the client used.
func (h *Handler) getRepository(w http.ResponseWriter, r *http.Request, rest string) {
	p, err := h.opts.Auth.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	key, ok := pathSegment(rest)
	if !ok {
		h.fail(w, errNotFound)
		return
	}
	rp, err := h.readable(r, p, key)
	if err != nil {
		h.fail(w, err)
		return
	}
	if rp == nil {
		h.notFound(w, p)
		return
	}
	c := repositoryConfig{Key: key, RClass: rclass(rp.Kind), PackageType: packageType(rp.Format),
		Description: rp.Description}
	switch {
	case rp.Remote != nil:
		if c.URL, err = h.upstream(r, p, rp.Remote.URL); err != nil {
			h.fail(w, err)
			return
		}
	case rp.Virtual != nil:
		// Only the members the caller may read: the others are hidden, so must not be named here either.
		for _, m := range rp.Virtual.Members {
			ok, err := h.readableName(r, p, m)
			if err != nil {
				h.fail(w, err)
				return
			}
			if ok {
				c.Repositories = append(c.Repositories, m)
			}
		}
		if d := rp.Virtual.DefaultDeploy; d != "" && slices.Contains(c.Repositories, d) {
			c.DefaultDeploymentRepo = d
		} else if d != "" {
			ok, err := h.readableName(r, p, d)
			if err != nil {
				h.fail(w, err)
				return
			}
			if ok {
				c.DefaultDeploymentRepo = d
			}
		}
	}
	w.Header().Set("Content-Type", mediaTypes[rp.Kind])
	w.WriteHeader(http.StatusOK)
	_ = jsonEncode(w, c)
}

// readableName reports whether name is a repository (by its own name, not an alias) the caller may read.
func (h *Handler) readableName(r *http.Request, p *auth.Principal, name string) (bool, error) {
	rp, err := h.get(r.Context(), name)
	if errors.Is(err, repo.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return h.allowed(r.Context(), p, rp, "", auth.Read)
}

// upstream is a remote's upstream URL as the caller may see it: without credentials or a query, and, when it points
// at this server (a remote proxying another repository here), only if the caller may read the repository it names;
// otherwise empty, so a hidden repository's name never shows through it.
func (h *Handler) upstream(r *http.Request, p *auth.Principal, raw string) (string, error) {
	u := upstreamURL(raw)
	if u == "" || h.opts.PublicURL == "" {
		return u, nil
	}
	pu, err1 := url.Parse(h.opts.PublicURL)
	uu, err2 := url.Parse(u)
	if err1 != nil || err2 != nil {
		return "", nil
	}
	if !strings.EqualFold(uu.Host, pu.Host) {
		return u, nil
	}
	rest, ok := strings.CutPrefix(uu.Path, strings.TrimSuffix(pu.Path, "/")+"/")
	if !ok {
		return "", nil
	}
	seg := strings.Split(rest, "/")
	if len(seg) < 2 || seg[1] == "" {
		return "", nil
	}
	// /artifactory/<key>/... names a repository by key (an alias, a name or <remote>-cache); /<format>/<repo>/...
	// by name.
	if seg[0] == strings.TrimPrefix(Prefix, "/") {
		rp, err := h.readable(r, p, seg[1])
		if err != nil || rp == nil {
			return "", err
		}
		return u, nil
	}
	ok, err := h.readableName(r, p, seg[1])
	if err != nil || !ok {
		return "", err
	}
	return u, nil
}
