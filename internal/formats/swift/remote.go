// SPDX-License-Identifier: Apache-2.0

package swift

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	defaultMetadataTTL = 10 * time.Minute
	maxDoc             = 64 << 20
	maxArchive         = 2 << 30
	// permanent marks cached documents that never change (a release's metadata).
	permanent time.Duration = -1

	jsonType = "application/vnd.swift.registry.v1+json"
	zipType  = "application/vnd.swift.registry.v1+zip"
)

// defaultFileHosts are where well-known upstreams serve archives, for remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{"github.com": {"codeload.github.com"}}

// githubMode reports whether a remote's upstream is GitHub itself rather than a package registry: packages are
// then GitHub repositories (scope = owner, name = repository), releases their semantic-version tags.
func githubMode(rp *repo.Repository) bool {
	u, err := url.Parse(rp.Remote.URL)
	return err == nil && u.Host == "github.com"
}

func fileHosts(rp *repo.Repository) []string {
	if len(rp.Remote.FileHosts) > 0 {
		return rp.Remote.FileHosts
	}
	if u, err := url.Parse(rp.Remote.URL); err == nil {
		return defaultFileHosts[u.Host]
	}
	return nil
}

func (h *handler) upstream(rp *repo.Repository, accept string) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: fileHosts(rp)}
	if accept != "" {
		up.Header = http.Header{"Accept": {accept}}
	}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

func upstreamURL(rp *repo.Repository, p string) string {
	return strings.TrimSuffix(rp.Remote.URL, "/") + "/" + p
}

func allowed(cfg *repo.RemoteConfig, p pkg) bool {
	s := p.path() + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, s)) && !pathmatch.Any(cfg.Exclude, s)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func readUpload(ctx context.Context, u *blob.Upload, limit int64) ([]byte, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// cachedDoc returns an upstream document cached at p: kept for ttl (or for good), fetched once across the cluster
// when missing or older, served from cache when the upstream is unreachable. A document check refuses never
// replaces the cached one, and a cached copy that fails the check counts as missing.
// A paged document (a registry's release list) is followed through its Link rel="next" pages and kept merged.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link, accept string, ttl time.Duration, paged bool, check func([]byte) error) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	var cached []byte
	if a != nil {
		if cached, err = h.read(ctx, a, maxDoc); err != nil {
			return nil, err
		}
		if check(cached) != nil {
			a, cached = nil, nil
		}
	}
	fresh := func(a *artifact.Artifact) bool { return ttl == permanent || time.Since(a.UpdatedAt) < ttl }
	if a != nil && (fresh(a) || rp.Remote.Offline) {
		return cached, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, err := h.upstream(rp, accept)
	if err != nil {
		return nil, err
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, resp, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxDoc})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		b, err := readUpload(ctx, u, maxDoc)
		if err != nil {
			return err
		}
		if err := check(b); err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if next := linkNext(resp.Link); paged && next != "" {
			merged, err := h.releasePages(ctx, rp, up, link, b, next)
			if err != nil {
				return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
			}
			mu, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(merged), blob.Expect{Size: int64(len(merged)), MaxSize: maxDoc})
			if err != nil {
				return err
			}
			defer mu.Discard(ctx)
			u = mu
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream", Overwrite: true})
		return err
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, a != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if a == nil || errors.Is(err, remote.ErrNotFound) {
			return nil, err
		}
		h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
		return cached, nil
	}
	if a, err = h.svc.Artifacts.Get(ctx, rp.ID, p); err != nil {
		return nil, err
	}
	return h.read(ctx, a, maxDoc)
}

// gitTags parses a git smart HTTP ref advertisement (info/refs?service=git-upload-pack) into tag names.
func gitTags(b []byte) ([]string, error) {
	const head = "# service=git-upload-pack\n"
	var tags []string
	sawHead := false
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("a truncated ref advertisement")
		}
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		if err != nil {
			return nil, errors.New("not a git ref advertisement")
		}
		if n == 0 { // a flush packet
			b = b[4:]
			continue
		}
		if n < 4 || int(n) > len(b) {
			return nil, errors.New("a truncated ref advertisement")
		}
		line := string(b[4:n])
		b = b[n:]
		if !sawHead {
			if line != head {
				return nil, errors.New("not a git-upload-pack ref advertisement")
			}
			sawHead = true
			continue
		}
		line, _, _ = strings.Cut(strings.TrimSuffix(line, "\n"), "\x00")
		_, ref, ok := strings.Cut(line, " ")
		if tag, isTag := strings.CutPrefix(ref, "refs/tags/"); ok && isTag && !strings.HasSuffix(tag, "^{}") {
			tags = append(tags, tag)
		}
	}
	if !sawHead {
		return nil, errors.New("not a git ref advertisement")
	}
	return tags, nil
}

// maxPages caps the pages of a release list that are followed.
const maxPages = 20

// linkNext extracts the target of a rel="next" Link header.
func linkNext(h string) string {
	for part := range strings.SplitSeq(h, ",") {
		target, params, _ := strings.Cut(part, ";")
		for p := range strings.SplitSeq(params, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(p), "="); strings.EqualFold(k, "rel") && strings.Trim(v, `"`) == "next" {
				target = strings.TrimSpace(target)
				if strings.HasPrefix(target, "<") && strings.HasSuffix(target, ">") {
					return target[1 : len(target)-1]
				}
			}
		}
	}
	return ""
}

// releasePages follows a release list's further pages (on the upstream's own host, at most maxPages in all) and
// returns the list with the releases of every page.
func (h *handler) releasePages(ctx context.Context, rp *repo.Repository, up remote.Upstream, link string, first []byte, next string) ([]byte, error) {
	var doc struct {
		Releases map[string]json.RawMessage `json:"releases"`
	}
	if err := json.Unmarshal(first, &doc); err != nil {
		return nil, err
	}
	base, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return nil, err
	}
	cur, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	for page := 2; next != ""; page++ {
		if page > maxPages {
			return nil, fmt.Errorf("the release list has more than %d pages", maxPages)
		}
		u, err := cur.Parse(next)
		if err != nil || u.Scheme != base.Scheme || u.Host != base.Host {
			return nil, fmt.Errorf("the release list's next page %q is not on the upstream", next)
		}
		dl, resp, err := h.svc.Fetcher.Download(ctx, up, u.String(), blob.Expect{Size: -1, MaxSize: maxDoc})
		if err != nil {
			return nil, err
		}
		b, err := readUpload(ctx, dl, maxDoc)
		dl.Discard(ctx)
		if err != nil {
			return nil, err
		}
		var more struct {
			Releases map[string]json.RawMessage `json:"releases"`
		}
		if json.Unmarshal(b, &more) != nil || more.Releases == nil {
			return nil, fmt.Errorf("page %d is not a release list", page)
		}
		for v, rel := range more.Releases {
			if _, dup := doc.Releases[v]; !dup {
				doc.Releases[v] = rel
			}
		}
		cur, next = u, linkNext(resp.Link)
	}
	return json.Marshal(doc)
}

// releasesDoc is a registry's list of a package's releases.
type releasesDoc struct {
	Releases map[string]struct {
		URL     string          `json:"url"`
		Problem json.RawMessage `json:"problem"`
	} `json:"releases"`
}

// remoteVersions returns an upstream's releases of a package: each version, with the tag it is on in GitHub mode.
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository, p pkg) (map[string]string, error) {
	if !allowed(rp.Remote, p) {
		return nil, nil
	}
	out := map[string]string{}
	if githubMode(rp) {
		link := upstreamURL(rp, p.path()+".git/info/refs?service=git-upload-pack")
		b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+p.path()+"/refs", link, "", metadataTTL(rp), false, func(b []byte) error {
			_, err := gitTags(b)
			return err
		})
		if isNotFound(err) || errors.Is(err, remote.ErrAuth) {
			return nil, nil // GitHub answers 401 for a repository that does not exist
		}
		if err != nil {
			return nil, err
		}
		tags, _ := gitTags(b)
		for _, t := range tags {
			v := strings.TrimPrefix(t, "v")
			if versionRE.MatchString(v) {
				if old, dup := out[v]; !dup || strings.HasPrefix(old, "v") { // prefer the tag without "v"
					out[v] = t
				}
			}
		}
		return out, nil
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+p.path()+"/releases.json", upstreamURL(rp, p.path()), jsonType, metadataTTL(rp), true, func(b []byte) error {
		var d releasesDoc
		if json.Unmarshal(b, &d) != nil || d.Releases == nil {
			return errors.New("not a release list")
		}
		return nil
	})
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var d releasesDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	for v, rel := range d.Releases {
		if versionRE.MatchString(v) && len(rel.Problem) == 0 {
			out[v] = ""
		}
	}
	return out, nil
}

// releaseDoc is a registry's metadata of a release.
type releaseDoc struct {
	ID        string          `json:"id"`
	Version   string          `json:"version"`
	Resources []resource      `json:"resources"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	Published string          `json:"publishedAt,omitempty"`
}

type resource struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Checksum string          `json:"checksum"`
	Signing  json.RawMessage `json:"signing,omitempty"`
}

// remoteReleaseDoc returns a registry upstream's metadata of a release (kept for good: a release never changes).
func (h *handler) remoteReleaseDoc(ctx context.Context, rp *repo.Repository, p pkg, version string) (*releaseDoc, error) {
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+p.path()+"/"+version+".json", upstreamURL(rp, p.path()+"/"+version), jsonType, permanent, false,
		func(b []byte) error {
			var d releaseDoc
			if json.Unmarshal(b, &d) != nil || !strings.EqualFold(d.ID, p.id()) || d.Version != version {
				return errors.New("not this release's metadata")
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	var d releaseDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// sourceArchive returns a release document's source archive resource.
func (d *releaseDoc) sourceArchive() *resource {
	for i := range d.Resources {
		if d.Resources[i].Name == "source-archive" {
			return &d.Resources[i]
		}
	}
	return nil
}

// remoteArchive returns a remote release's source archive: cached, or fetched once and kept with its manifests.
// From a registry the archive comes from the upstream (with its credentials) and is checked against the release's
// checksum; from GitHub it is the tag's zip from codeload.github.com (without credentials). GitHub builds that zip
// on request, so its first checksum is kept for good (_swift/<scope>/<name>/<version>.sha256): Package.resolved
// files record it, and an archive fetched again (after cleanup deleted the cached one) that differs is refused.
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, p pkg, version string) (*artifact.Artifact, error) {
	ap := archivePath(p, version)
	if !allowed(rp.Remote, p) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, p.id())
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, ap); err == nil {
		return a, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, ap)
	}
	var up remote.Upstream
	var link, checksum string
	var metadata json.RawMessage
	var err error
	if githubMode(rp) {
		vs, err := h.remoteVersions(ctx, rp, p)
		if err != nil {
			return nil, err
		}
		tag, ok := vs[version]
		if !ok {
			return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, p.id(), version)
		}
		link = "https://codeload.github.com/" + p.path() + "/zip/refs/tags/" + url.PathEscape(tag)
		if !slices.Contains(fileHosts(rp), "codeload.github.com") {
			return nil, fmt.Errorf("%w: archives on codeload.github.com are not fetched (remote.fileHosts)", remote.ErrUpstream)
		}
		up = remote.Upstream{Label: rp.Name, Timeout: rp.Remote.Timeout.Std(), RateLimitWait: rp.Remote.RateLimitWait.Std(), RedirectHosts: fileHosts(rp)} // no credentials
		metadata, _ = json.Marshal(map[string]any{"repositoryURLs": []string{"https://github.com/" + p.path() + ".git"}})
		pinned, err := h.svc.Artifacts.Get(ctx, rp.ID, pinPath(p, version))
		switch {
		case err == nil:
			b, err := h.read(ctx, pinned, 128)
			if err != nil {
				return nil, err
			}
			checksum = strings.TrimSpace(string(b))
		case !errors.Is(err, artifact.ErrNotFound):
			return nil, err
		}
	} else {
		d, err := h.remoteReleaseDoc(ctx, rp, p, version)
		if err != nil {
			return nil, err
		}
		res := d.sourceArchive()
		if res == nil {
			return nil, fmt.Errorf("%w: %s %s has no source archive", artifact.ErrNotFound, p.id(), version)
		}
		checksum, metadata = strings.ToLower(res.Checksum), d.Metadata
		link = upstreamURL(rp, p.path()+"/"+version+".zip")
		if up, err = h.upstream(rp, zipType); err != nil {
			return nil, err
		}
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, ap)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		dl, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxArchive})
		if err != nil {
			return err
		}
		defer dl.Discard(ctx)
		if checksum != "" && "sha256:"+checksum != dl.Digest {
			what := "the release gives"
			if githubMode(rp) {
				what = "GitHub's archive first had (and Package.resolved files record)"
			}
			return fmt.Errorf("%w: %s: checksum %s, %s %s", remote.ErrUpstream, ap, strings.TrimPrefix(dl.Digest, "sha256:"), what, checksum)
		}
		manifests, err := uploadManifests(ctx, dl)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, ap, err) //nolint:errorlint // reported, not matched
		}
		b, err := json.Marshal(meta{Metadata: metadata, Manifests: manifests})
		if err != nil {
			return err
		}
		if githubMode(rp) && checksum == "" {
			sum := strings.TrimPrefix(dl.Digest, "sha256:") + "\n"
			pin, err := h.svc.Blobs.Ingest(ctx, strings.NewReader(sum), blob.Expect{Size: int64(len(sum))})
			if err != nil {
				return err
			}
			defer pin.Discard(ctx)
			if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, pinPath(p, version), pin, artifact.PutOptions{ContentType: "text/plain"}); err != nil {
				return err
			}
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, ap, dl, artifact.PutOptions{ContentType: "application/zip",
			Metadata: b, Package: &artifact.Package{PURL: purlOf(p, version, metadata)}}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", ap, "digest", dl.Digest, "size", dl.Size)
		return nil
	}
	if err = h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+ap, done, fetch); err != nil {
		return nil, err
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, ap)
}

// pinPath is where a GitHub archive's first checksum is kept.
func pinPath(p pkg, version string) string {
	return dirMeta + "/" + p.path() + "/" + version + ".sha256"
}

// githubPkg returns the package a GitHub repository URL names (https://github.com/owner/repo(.git), or
// git@github.com:owner/repo.git).
func githubPkg(raw string) (pkg, bool) {
	s := strings.TrimSuffix(strings.TrimSpace(raw), "/")
	if rest, ok := strings.CutPrefix(s, "git@github.com:"); ok {
		s = "https://github.com/" + rest
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "ssh") || !strings.EqualFold(u.Hostname(), "github.com") {
		return pkg{}, false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 {
		return pkg{}, false
	}
	return parsePkg(parts[0], strings.TrimSuffix(parts[1], ".git"))
}

// remoteIdentifiers returns the packages an upstream knows for a source repository URL.
func (h *handler) remoteIdentifiers(ctx context.Context, rp *repo.Repository, repoURL string) ([]pkg, error) {
	if githubMode(rp) {
		p, ok := githubPkg(repoURL)
		if !ok || !allowed(rp.Remote, p) {
			return nil, nil
		}
		vs, err := h.remoteVersions(ctx, rp, p)
		if err != nil || len(vs) == 0 {
			return nil, err
		}
		return []pkg{p}, nil
	}
	sum := sha256.Sum256([]byte(repoURL))
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/identifiers/"+hex.EncodeToString(sum[:16])+".json",
		upstreamURL(rp, "identifiers?url="+url.QueryEscape(repoURL)), jsonType, metadataTTL(rp), false, func(b []byte) error {
			var d struct {
				Identifiers []string `json:"identifiers"`
			}
			if json.Unmarshal(b, &d) != nil || d.Identifiers == nil {
				return errors.New("not an identifier list")
			}
			return nil
		})
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var d struct {
		Identifiers []string `json:"identifiers"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	var out []pkg
	for _, id := range d.Identifiers {
		scope, name, _ := strings.Cut(id, ".")
		if p, ok := parsePkg(scope, name); ok && allowed(rp.Remote, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// jsonEncode writes v as JSON without escaping HTML characters.
func jsonEncode(w io.Writer, v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(b.Bytes())
	return err
}
