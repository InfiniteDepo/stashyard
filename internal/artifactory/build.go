// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxBuildInfo bounds a published build info: the native API's limit on its own build bodies.
const maxBuildInfo = 16 << 20

// jfrogTime is the timestamp format of Artifactory's build info (build-info-go's TimeFormat).
const jfrogTime = "2006-01-02T15:04:05.000-0700"

// BuildInfo is the part of Artifactory's build info (PUT api/build, as jfrog-client-go sends it) that Stashyard
// records. Other fields (agents, issues, module types and properties, excluded artifacts) are accepted and ignored.
type BuildInfo struct {
	Name           string            `json:"name"`
	Number         string            `json:"number"`
	Started        string            `json:"started"`
	DurationMillis int64             `json:"durationMillis"`
	URL            string            `json:"url"`
	Properties     map[string]string `json:"properties"`
	VCS            []struct {
		URL      string `json:"url"`
		Revision string `json:"revision"`
	} `json:"vcs"`
	// VCSRevision and VCSURL are the fields of older clients, used when vcs is empty.
	VCSRevision string        `json:"vcsRevision"`
	VCSURL      string        `json:"vcsUrl"`
	Modules     []BuildModule `json:"modules"`
}

// BuildModule is one module of a BuildInfo.
type BuildModule struct {
	ID        string `json:"id"`
	Artifacts []struct {
		Name                   string `json:"name"`
		Path                   string `json:"path"`
		OriginalDeploymentRepo string `json:"originalDeploymentRepo"`
		Sha256                 string `json:"sha256"`
	} `json:"artifacts"`
	Dependencies []struct {
		ID         string `json:"id"`
		Repository string `json:"repository"`
		Sha256     string `json:"sha256"`
		Sha1       string `json:"sha1"`
	} `json:"dependencies"`
}

// nativeBuild is the body of the native POST /api/v1/builds that a BuildInfo becomes.
type nativeBuild struct {
	Name         string            `json:"name"`
	Number       string            `json:"number"`
	VCSRevision  string            `json:"vcsRevision,omitempty"`
	VCSURL       string            `json:"vcsUrl,omitempty"`
	CIURL        string            `json:"ciUrl,omitempty"`
	StartedAt    *time.Time        `json:"startedAt,omitempty"`
	FinishedAt   *time.Time        `json:"finishedAt,omitempty"`
	Properties   map[string]string `json:"properties,omitempty"`
	Close        bool              `json:"close"`
	Artifacts    []nativeItem      `json:"artifacts"`
	Dependencies []nativeItem      `json:"dependencies"`
}

type nativeItem struct {
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path"`
	Digest     string `json:"digest,omitempty"`
}

// badBuild is a 400 whose message is shown to the client.
func badBuild(format string, args ...any) error {
	return httpx.Public(fmt.Errorf("%w: "+format, append([]any{httpx.ErrBadRequest}, args...)...))
}

// publishBuild serves PUT api/build (ADR 0020, "Later"; docs/artifactory.md): Artifactory's build info, recorded as a
// closed Stashyard build (ADR 0017) through the native POST /api/v1/builds, so its checks all apply: deploy on the
// build name (ADR 0022) and on each artifact, which is pinned at the sha256 the client sends, and a number that
// exists is never replaced (409). Each artifact's repository is its originalDeploymentRepo, as an Artifactory key
// (aliases and <remote>-cache resolve); one the caller may not read answers like a missing one. Dependencies are recorded by id and sha256. jf rt download
// sends only sha1 and md5: a sha1 is mapped to the sha256 of a file the caller may read with that sha1, and a
// dependency with neither a sha256 nor such a file is left out, since a Stashyard build records a dependency by its
// digest.
func (h *Handler) publishBuild(w http.ResponseWriter, r *http.Request, _ string) {
	p, err := h.opts.Auth.Principal(r)
	if err == nil && p.Anonymous() {
		err = auth.ErrUnauthenticated // credentials, so a client sends them
	}
	if err == nil && h.opts.Builds == nil {
		err = errNotFound
	}
	if err == nil && r.URL.Query().Get("project") != "" {
		err = badBuild("projects are not supported; publish without --project")
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	var bi BuildInfo
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBuildInfo)).Decode(&bi); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.fail(w, badBuild("the build info is larger than %d bytes", maxBuildInfo))
		} else {
			h.fail(w, badBuild("invalid build info JSON"))
		}
		return
	}
	nb, bySHA1, err := toNative(&bi)
	if err == nil {
		// Deploy on the build name (ADR 0022), as the native API checks it, before resolving anything.
		err = h.opts.Auth.AuthorizeBuild(r, nb.Name, auth.Deploy)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	// Each artifact's repository and path, as the caller may see them: a hidden one answers like a missing one. Each
	// key is resolved once.
	type resolved struct {
		rp  *repo.Repository
		pad []string
	}
	keys := map[string]resolved{}
	for i, it := range nb.Artifacts {
		k, ok := keys[it.Repository]
		if !ok {
			rp, pad, err := h.resolve(r.Context(), it.Repository)
			if err != nil {
				h.fail(w, err)
				return
			}
			k = resolved{rp, pad}
			keys[it.Repository] = k
		}
		rp, err := h.readableResolved(r, p, it.Repository, it.Path, k.rp, k.pad)
		if err != nil {
			h.fail(w, err)
			return
		}
		if rp == nil {
			h.notFound(w, p)
			return
		}
		nb.Artifacts[i].Repository = rp.Name
	}
	if len(bySHA1) > 0 {
		if err := h.resolveSHA1(r, p, nb, bySHA1); err != nil {
			h.fail(w, err)
			return
		}
	}
	body, err := json.Marshal(nb)
	if err != nil {
		h.fail(w, err)
		return
	}
	d := r.Clone(r.Context())
	d.Method, d.URL, d.RequestURI = http.MethodPost, &url.URL{Path: "/api/v1/builds"}, ""
	d.Body, d.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	d.Header.Set("Content-Type", "application/json")
	c := h.newCapture(w, r.Context(), true)
	h.opts.Builds.ServeHTTP(c.out, d)
	if c.finish() {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// toNative maps a BuildInfo onto the native build body. Artifacts keep their Artifactory keys as repositories.
// Dependencies with a sha1 but no sha256 are returned apart, by sha1 (lower case), for resolveSHA1.
func toNative(bi *BuildInfo) (*nativeBuild, map[string][]nativeItem, error) {
	nb := &nativeBuild{Name: bi.Name, Number: bi.Number, CIURL: ciURL(bi.URL), Properties: bi.Properties, Close: true,
		VCSRevision: bi.VCSRevision, VCSURL: bi.VCSURL, Artifacts: []nativeItem{}, Dependencies: []nativeItem{}}
	for _, v := range bi.VCS {
		if v.Revision != "" || v.URL != "" {
			nb.VCSRevision, nb.VCSURL = v.Revision, v.URL
			break
		}
	}
	nb.VCSURL = webURL(nb.VCSURL)
	var artifacts, deps int
	for _, m := range bi.Modules {
		artifacts += len(m.Artifacts)
		deps += len(m.Dependencies)
	}
	if artifacts > builds.MaxArtifacts {
		return nil, nil, badBuild("a build holds at most %d artifacts", builds.MaxArtifacts)
	}
	if deps > builds.MaxDependencies {
		return nil, nil, badBuild("a build holds at most %d dependencies", builds.MaxDependencies)
	}
	if bi.Started != "" {
		t, err := time.Parse(jfrogTime, bi.Started)
		if err != nil {
			if t, err = time.Parse(time.RFC3339Nano, bi.Started); err != nil {
				return nil, nil, badBuild("started %q is not a timestamp like 2006-01-02T15:04:05.000-0700", bi.Started)
			}
		}
		nb.StartedAt = &t
		if bi.DurationMillis > 0 {
			f := t.Add(time.Duration(bi.DurationMillis) * time.Millisecond)
			nb.FinishedAt = &f
		}
	}
	seen, seenDep := map[nativeItem]bool{}, map[nativeItem]bool{}
	bySHA1 := map[string][]nativeItem{}
	for _, m := range bi.Modules {
		for _, a := range m.Artifacts {
			path := a.Path
			if path == "" {
				path = a.Name
			}
			if a.OriginalDeploymentRepo == "" {
				return nil, nil, badBuild("artifact %q of module %q has no originalDeploymentRepo: Stashyard needs the "+
					"repository each artifact was deployed to", path, m.ID)
			}
			it := nativeItem{Repository: a.OriginalDeploymentRepo, Path: strings.TrimPrefix(path, "/")}
			if a.Sha256 != "" {
				it.Digest = "sha256:" + strings.ToLower(a.Sha256)
			}
			if !seen[it] {
				seen[it] = true
				nb.Artifacts = append(nb.Artifacts, it)
			}
		}
		for _, dep := range m.Dependencies {
			it := nativeItem{Repository: dep.Repository, Path: dep.ID}
			if dep.Sha256 == "" {
				if sha1 := strings.ToLower(dep.Sha1); isHex(sha1, 40) && !seenDep[it] {
					seenDep[it] = true
					bySHA1[sha1] = append(bySHA1[sha1], it)
				}
				continue
			}
			it.Digest = "sha256:" + strings.ToLower(dep.Sha256)
			if !seenDep[it] {
				seenDep[it] = true
				nb.Dependencies = append(nb.Dependencies, it)
			}
		}
	}
	return nb, bySHA1, nil
}

// resolveSHA1 adds the dependencies of bySHA1 to nb with the sha256 of a file the caller may read whose sha1 it is.
// It takes the same steps whatever exists: the repositories the caller may read (readableStores), then one query for
// the files with those sha1s in them only (artifact.Store.BySHA1), checked in memory by path as firstReadable does. A
// file in a repository the caller may not read is never read, so a sha1 found only there answers like one found
// nowhere, and the publish learns no more than api/search/checksum would tell. A sha1 no such file has, or one not
// yet known (BackfillChecksums), is left out. The lookup runs under one deadline, artifactory.aql.timeout.
func (h *Handler) resolveSHA1(r *http.Request, p *auth.Principal, nb *nativeBuild, bySHA1 map[string][]nativeItem) error {
	ctx, cancel := context.WithTimeout(r.Context(), cmp.Or(h.opts.AQLTimeout, defaultAQLTimeout))
	defer cancel()
	expired := func(err error) error {
		if ctx.Err() != nil && r.Context().Err() == nil {
			return errAQLTooExpensive
		}
		return err
	}
	readable, ids, err := h.readableStores(ctx, p)
	if err != nil {
		return expired(err)
	}
	files, err := h.bySHA1(ctx, slices.Sorted(maps.Keys(bySHA1)), ids, sha1Candidates)
	if err != nil {
		return expired(err)
	}
	for _, a := range files {
		deps, ok := bySHA1[a.SHA1]
		rp := readable[a.RepositoryID]
		if !ok || rp == nil {
			continue // an earlier file with this sha1 gave the dependencies their digest
		}
		allowed, err := h.allowed(ctx, p, rp, a.Path, auth.Read)
		if err != nil {
			return expired(err)
		}
		if !allowed || format.Hidden(rp.Format, a.Path) {
			continue
		}
		for _, d := range deps {
			d.Digest = a.Digest
			nb.Dependencies = append(nb.Dependencies, d)
		}
		delete(bySHA1, a.SHA1)
	}
	return nil
}

// sha1Candidates is how many files with one sha1 resolveSHA1 reads at most, in the repositories the caller may read
// (in part: a file at a path outside a grant is read, then skipped), as a checksum deploy does.
const sha1Candidates = maxDigestCandidates

// ciURL returns a CI run's URL without credentials, query or fragment, which may carry a token. A URL that is no
// http or https URL is returned as it is, for the build's checks to refuse.
func ciURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return s
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

// webURL returns a repository URL as an http or https URL without credentials, which is all a build records (a CI
// checkout's remote may carry a token, https://ci-token:<token>@host/...): an scp-style or ssh://
// Git remote (git@host:org/repo.git, ssh://git@host:22/org/repo.git) becomes https://host/org/repo.git, and anything
// else that is no http or https URL is dropped.
func webURL(s string) string {
	if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		u.User = nil // a CI remote may carry a token
		return u.String()
	}
	host, path := "", ""
	if u, err := url.Parse(s); err == nil && (u.Scheme == "ssh" || u.Scheme == "git+ssh") && u.Hostname() != "" {
		host, path = u.Hostname(), strings.TrimPrefix(u.Path, "/")
	} else if at, rest, ok := strings.Cut(s, "@"); ok && !strings.Contains(at, "/") && !strings.Contains(s, "://") {
		host, path, _ = strings.Cut(rest, ":")
	}
	if host == "" || path == "" || strings.ContainsAny(host, "/?#@ ") || strings.HasPrefix(path, "/") {
		return ""
	}
	out := "https://" + host + "/" + path
	if u, err := url.Parse(out); err != nil || u.Host != host {
		return ""
	}
	return out
}
