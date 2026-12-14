// SPDX-License-Identifier: Apache-2.0

package pypi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long a cached upstream project page is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// maxPage caps an upstream project page.
const maxPage = 32 << 20

// remoteDocument is a remote project's cached index page.
type remoteDocument struct {
	Files []distFile `json:"files"`
}

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: cfg.FileHosts}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

func allowed(cfg *repo.RemoteConfig, project string) bool {
	p := project + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

// simpleURL is the upstream page of a project. The remote URL is the index root (https://pypi.org), or its
// simple API (https://pypi.org/simple/).
func simpleURL(base, project string) string {
	base = strings.TrimSuffix(base, "/")
	if !strings.HasSuffix(base, "/simple") {
		base += "/simple"
	}
	return base + "/" + project + "/"
}

func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, project string) (*artifact.Artifact, *remoteDocument, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, project+"/"+dirMeta+"/"+fileSimple)
	if err != nil {
		return nil, nil, err
	}
	if a.Size > maxPage {
		return nil, nil, fmt.Errorf("%s is too large", a.Path)
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rc.Close() }()
	var doc remoteDocument
	if err := json.NewDecoder(rc).Decode(&doc); err != nil {
		return nil, nil, err
	}
	return a, &doc, nil
}

// remoteDoc returns a remote project's page: cached, or fetched once across the cluster when missing or older
// than the metadata TTL. A stale copy is served when the upstream is unreachable.
func (h *handler) remoteDoc(ctx context.Context, rp *repo.Repository, project string) (*remoteDocument, error) {
	ttl := rp.Remote.MetadataTTL.Std()
	if ttl <= 0 {
		ttl = defaultMetadataTTL
	}
	cachedA, cached, err := h.cachedDoc(ctx, rp, project)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	fresh := func(a *artifact.Artifact) bool { return a != nil && time.Since(a.UpdatedAt) < ttl }
	if fresh(cachedA) || rp.Remote.Offline || !allowed(rp.Remote, project) {
		if cached != nil {
			return cached, nil
		}
		return nil, fmt.Errorf("%w: project %s", artifact.ErrNotFound, project)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	up.Header = http.Header{"Accept": {typeSimpleJSON + ", " + typeSimpleHTML + ";q=0.2, text/html;q=0.1"}}
	p := project + "/" + dirMeta + "/" + fileSimple
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		src := simpleURL(rp.Remote.URL, project)
		body, resp, err := h.svc.Fetcher.Fetch(ctx, up, src, maxPage)
		if err != nil {
			return err
		}
		doc, err := parsePage(src, project, body, resp.ContentType)
		if err != nil {
			return fmt.Errorf("%w: upstream sent an unreadable page for %s: %v", remote.ErrUpstream, project, err) //nolint:errorlint // a 502
		}
		b, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
		if err != nil {
			return err
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
		if err == nil {
			h.svc.Log.Info("cached project page from upstream", "repo", rp.Name, "project", project, "files", len(doc.Files))
		}
		return err
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, cached != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if cached != nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached project page", "repo", rp.Name, "project", project, "err", err)
			return cached, nil
		}
		return nil, err
	}
	_, doc, err := h.cachedDoc(ctx, rp, project)
	return doc, err
}

// sha256RE matches a hex SHA-256.
var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// parsePage reads an upstream project page, in the PEP 691 JSON form or the PEP 503 HTML form. File URLs are
// resolved against the page's URL.
func parsePage(pageURL, project string, body []byte, contentType string) (*remoteDocument, error) {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil, err
	}
	doc := &remoteDocument{Files: []distFile{}}
	add := func(f distFile, href string) {
		u, err := base.Parse(href)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !validFile(f.Filename) {
			return
		}
		if frag := u.Fragment; f.SHA256 == "" && strings.HasPrefix(frag, "sha256=") {
			f.SHA256 = strings.ToLower(strings.TrimPrefix(frag, "sha256="))
		}
		u.Fragment = ""
		f.URL = u.String()
		if f.SHA256 != "" && !sha256RE.MatchString(f.SHA256) {
			// A malformed hash: the file is listed, but refused rather than fetched unchecked (see remoteFile).
			f.SHA256, f.BadHash = "", true
		}
		if v, ok := versionOf(project, f.Filename); ok {
			// The normal form where there is one, for the package URL; another is kept as it is, and the gate treats
			// a version it cannot order as affected.
			f.Version, _ = canonicalVersion(v)
		}
		doc.Files = append(doc.Files, f)
	}
	if strings.HasPrefix(contentType, typeSimpleJSON) || (len(body) > 0 && body[0] == '{') {
		var page struct {
			Files []struct {
				Filename       string            `json:"filename"`
				URL            string            `json:"url"`
				Hashes         map[string]string `json:"hashes"`
				RequiresPython string            `json:"requires-python"`
				Yanked         json.RawMessage   `json:"yanked"`
				Size           int64             `json:"size"`
				UploadTime     string            `json:"upload-time"`
			} `json:"files"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			d := distFile{Filename: f.Filename, SHA256: strings.ToLower(f.Hashes["sha256"]), RequiresPython: f.RequiresPython,
				Size: f.Size}
			var reason string
			switch {
			case json.Unmarshal(f.Yanked, &reason) == nil:
				d.Yanked, d.YankedReason = true, reason
			case string(f.Yanked) == "true":
				d.Yanked = true
			}
			if t, err := time.Parse(time.RFC3339Nano, f.UploadTime); err == nil {
				d.UploadTime = &t
			}
			add(d, f.URL)
		}
		return doc, nil
	}
	for _, m := range anchorRE.FindAllSubmatch(body, -1) {
		attrs := map[string]string{}
		for _, a := range attrRE.FindAllSubmatch(m[1], -1) {
			v := a[2]
			if v == nil {
				v = a[3]
			}
			attrs[strings.ToLower(string(a[1]))] = html.UnescapeString(string(v))
		}
		href, ok := attrs["href"]
		if !ok {
			continue
		}
		d := distFile{Filename: strings.TrimSpace(html.UnescapeString(string(m[2]))), RequiresPython: attrs["data-requires-python"]}
		if reason, ok := attrs["data-yanked"]; ok {
			d.Yanked, d.YankedReason = true, reason
		}
		add(d, href)
	}
	return doc, nil
}

var (
	anchorRE = regexp.MustCompile(`(?is)<a\s([^>]*)>([^<]*)</a>`)
	attrRE   = regexp.MustCompile(`(?is)([a-z][a-z0-9-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
)

// remoteFile returns a remote project's file: cached, or fetched once across the cluster from where the upstream
// page links it, and checked against the page's sha256.
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, project, file string) (*artifact.Artifact, error) {
	p := project + "/" + file
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err == nil || !errors.Is(err, artifact.ErrNotFound) {
		return a, err
	}
	doc, err := h.remoteDoc(ctx, rp, project)
	if err != nil {
		return nil, err
	}
	var f *distFile
	for i := range doc.Files {
		if doc.Files[i].Filename == file {
			f = &doc.Files[i]
		}
	}
	if f == nil || rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, src, err := h.fileSource(rp, f.URL, f.SHA256)
	if err != nil {
		return nil, err
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	if f.BadHash {
		// Kept for good, the file could be an error page: fail closed until the upstream lists a valid hash.
		return nil, fmt.Errorf("%w: the upstream lists %s with a malformed sha256", remote.ErrUpstream, f.Filename)
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		exp := blob.Expect{Size: -1}
		if f.SHA256 != "" {
			exp.Digest = "sha256:" + f.SHA256
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, src, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // a 502, not a 400
		}
		if err != nil {
			return err
		}
		meta, err := json.Marshal(fileMeta{Version: f.Version, RequiresPython: f.RequiresPython, Yanked: f.Yanked,
			YankedReason: f.YankedReason})
		if err != nil {
			u.Discard(ctx)
			return err
		}
		opts := artifact.PutOptions{ContentType: "application/octet-stream", Overwrite: true, Metadata: meta}
		if f.Version != "" {
			opts.Package = &artifact.Package{PURL: purlOf(project, f.Version), PublishedAt: f.UploadTime}
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		if opts.Package != nil && h.svc.Gate != nil {
			h.svc.Gate.Changed()
		}
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// defaultFileHosts are where well-known indexes serve files, for remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{"pypi.org": {"files.pythonhosted.org"}}

// fileHosts lists the hosts other than the upstream's that a remote fetches files from.
func fileHosts(rp *repo.Repository, base *url.URL) []string {
	if len(rp.Remote.FileHosts) > 0 {
		return rp.Remote.FileHosts
	}
	return defaultFileHosts[base.Host]
}

// fileSource decides how a file the upstream page links is fetched. Indexes may serve files from another host
// (pypi.org links files.pythonhosted.org), but only from hosts the remote allows (remote.fileHosts), so a page
// cannot point the server at an arbitrary, possibly internal, address. From another host, a file needs a sha256
// in the page, is never fetched over plain http from an https upstream, and gets none of the upstream's
// credentials.
func (h *handler) fileSource(rp *repo.Repository, link, sha256 string) (remote.Upstream, string, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return up, "", err
	}
	base, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return up, "", err
	}
	u, err := url.Parse(link)
	if err != nil {
		return up, "", fmt.Errorf("%w: invalid file URL", remote.ErrUpstream)
	}
	u.User = nil
	if u.Host != base.Host {
		if !slices.Contains(fileHosts(rp, base), u.Host) {
			return up, "", fmt.Errorf("%w: the upstream links a file on %s, which remote.fileHosts does not list", remote.ErrUpstream, u.Host)
		}
		if sha256 == "" {
			return up, "", fmt.Errorf("%w: the upstream links a file on another host without a sha256", remote.ErrUpstream)
		}
		if u.Scheme != "https" && base.Scheme == "https" {
			return up, "", fmt.Errorf("%w: the upstream links a file over plain http on another host", remote.ErrUpstream)
		}
		up.Username, up.Password = "", ""
	} else {
		u.Scheme = base.Scheme
	}
	return up, u.String(), nil
}
