// SPDX-License-Identifier: Apache-2.0

package chef

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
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
	// maxUniverse caps an upstream's universe (the Supermarket's is about 8 MiB) and the cached copy made from it.
	maxUniverse = 64 << 20
	// maxVersionDoc caps an upstream's description of a version.
	maxVersionDoc = 1 << 20
	maxArchive    = 1 << 30
	// universePath is where a remote's universe is cached.
	universePath = dirMeta + "/remote/universe.json"
)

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

// apiRoot is the upstream's Supermarket URL (remote.url, such as https://supermarket.chef.io), which /universe and
// /api/v1/... are appended to, as clients append them.
func apiRoot(rp *repo.Repository) string { return strings.TrimSuffix(rp.Remote.URL, "/") }

func allowed(cfg *repo.RemoteConfig, name string) bool {
	p := name + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

// cachedDoc returns a document made from upstream answers and cached at p: cached for the metadata TTL, made once
// across the cluster when missing or older, and served from cache when the upstream is unreachable. It returns the
// document's digest, and its bytes unless known says the caller already holds the document with that digest.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p string, known func(digest string) bool,
	build func(context.Context, remote.Upstream) ([]byte, error)) ([]byte, string, error) {
	load := func(a *artifact.Artifact) ([]byte, string, error) {
		if known(a.Digest) {
			return nil, a.Digest, nil
		}
		b, err := h.read(ctx, a, maxUniverse)
		return b, a.Digest, err
	}
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, "", err
	}
	fresh := func(a *artifact.Artifact) bool { return time.Since(a.UpdatedAt) < metadataTTL(rp) }
	if a != nil && (fresh(a) || rp.Remote.Offline) {
		return load(a)
	}
	if rp.Remote.Offline {
		return nil, "", fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, "", err
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		b, err := build(ctx, up)
		if err != nil {
			return err
		}
		if len(b) > maxUniverse {
			return fmt.Errorf("%w: %s is larger than %d MiB", remote.ErrUpstream, p, maxUniverse>>20)
		}
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
		return err
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, a != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if a == nil || errors.Is(err, remote.ErrNotFound) {
			return nil, "", err
		}
		h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
		return load(a)
	}
	if a, err = h.svc.Artifacts.Get(ctx, rp.ID, p); err != nil {
		return nil, "", err
	}
	return load(a)
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// origin is a URL's scheme, lowercase host and port (the scheme's default if it gives none): the Supermarket links
// https://supermarket.chef.io:443/... from https://supermarket.chef.io.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// upstreamLink resolves a link an upstream gives: a path is appended to the upstream's URL, as clients do; a full
// URL is accepted only on the upstream's own scheme, host and port.
func upstreamLink(rp *repo.Repository, link string) (string, error) {
	b, err := url.Parse(apiRoot(rp))
	if err != nil {
		return "", err
	}
	full := link
	if strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "//") {
		full = apiRoot(rp) + link
	}
	u, err := url.Parse(full)
	if err != nil || u.Host == "" || origin(u) != origin(b) || u.User != nil {
		return "", fmt.Errorf("%w: the upstream links %q, not on its own host", remote.ErrUpstream, link)
	}
	return u.String(), nil
}

// fileLink resolves where an upstream serves a version's tarball: on its host, or over https on a host
// remote.fileHosts lists, so an upstream cannot point the server at an arbitrary, possibly internal, address.
func fileLink(rp *repo.Repository, link string) (string, error) {
	if u, err := upstreamLink(rp, link); err == nil {
		return u, nil
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.User != nil || !slices.Contains(rp.Remote.FileHosts, u.Host) {
		return "", fmt.Errorf("%w: the upstream links a tarball at %q, which is neither on its host nor in remote.fileHosts",
			remote.ErrUpstream, link)
	}
	return u.String(), nil
}

// upstreamVersion is a version as a remote's cached universe keeps it.
type upstreamVersion struct {
	// Version is the version as the upstream writes it, when it differs from the canonical one (0.1 for 0.1.0):
	// the upstream's paths take it as written.
	Version      string            `json:"v,omitempty"`
	Dependencies map[string]string `json:"d,omitempty"`
}

// universeDoc is a remote's cached universe: cookbooks by lowercase name, their versions by canonical version.
type universeDoc struct {
	Cookbooks map[string]map[string]upstreamVersion `json:"cookbooks"`
}

// parseUniverse reads an upstream's universe, keeping the versions a client can install through this server: valid
// names and versions the upstream serves through its Supermarket API (location_type opscode or supermarket).
// Names are lowercased; when two names differ only in case, the lowercase one is kept. Of two versions that read
// the same (1.0 and 1.0.0), the one written canonically is kept.
func parseUniverse(b []byte) (*universeDoc, error) {
	var raw map[string]map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return nil, fmt.Errorf("%w: the upstream's universe is not a JSON object of cookbooks", remote.ErrUpstream)
	}
	doc := &universeDoc{Cookbooks: map[string]map[string]upstreamVersion{}}
	names := make([]string, 0, len(raw))
	for n := range raw {
		names = append(names, n)
	}
	slices.Sort(names) // uppercase sorts first: a lowercase name read later replaces it
	for _, original := range names {
		name, ok := parseName(original)
		if !ok || (doc.Cookbooks[name] != nil && original != name) {
			continue
		}
		versions := map[string]upstreamVersion{}
		for v, e := range raw[original] {
			c, ok := canonicalVersion(v)
			if _, dup := versions[c]; !ok || strings.Contains(v, "_") || dup && v != c {
				continue
			}
			var ent struct {
				LocationType string         `json:"location_type"`
				Dependencies map[string]any `json:"dependencies"`
			}
			if json.Unmarshal(e, &ent) != nil || (ent.LocationType != "opscode" && ent.LocationType != "supermarket") {
				continue
			}
			uv := upstreamVersion{Dependencies: stringMap(ent.Dependencies)}
			if v != c {
				uv.Version = v
			}
			versions[c] = uv
		}
		if len(versions) > 0 {
			doc.Cookbooks[name] = versions
		} else {
			delete(doc.Cookbooks, name)
		}
	}
	return doc, nil
}

// universeMemo keeps the last universe read for each remote, by the digest of its cached copy, so requests do not
// read and parse it again until it changes.
type universeMemo struct {
	mu sync.Mutex
	m  map[int64]memoEntry
}

type memoEntry struct {
	digest string
	doc    *universeDoc
}

func (m *universeMemo) get(repoID int64, digest string) *universeDoc {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[repoID]; ok && e.digest == digest {
		return e.doc
	}
	return nil
}

func (m *universeMemo) put(repoID int64, digest string, doc *universeDoc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[int64]memoEntry{}
	}
	m.m[repoID] = memoEntry{digest, doc}
}

// remoteUniverse returns a remote's universe, cached for the metadata TTL. remote.include and remote.exclude are
// applied by its readers, so a change to them applies at once.
func (h *handler) remoteUniverse(ctx context.Context, rp *repo.Repository) (*universeDoc, error) {
	var hit *universeDoc
	b, digest, err := h.cachedDoc(ctx, rp, universePath, func(d string) bool {
		hit = h.universe.get(rp.ID, d)
		return hit != nil
	}, func(ctx context.Context, up remote.Upstream) ([]byte, error) {
		b, _, err := h.svc.Fetcher.Fetch(ctx, up, apiRoot(rp)+"/universe", maxUniverse)
		if err != nil {
			return nil, err
		}
		doc, err := parseUniverse(b)
		if err != nil {
			return nil, err
		}
		return json.Marshal(doc)
	})
	if err != nil {
		return nil, err
	}
	if hit != nil {
		return hit, nil
	}
	var doc universeDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Cookbooks == nil {
		doc.Cookbooks = map[string]map[string]upstreamVersion{}
	}
	h.universe.put(rp.ID, digest, &doc)
	return &doc, nil
}

// upstreamFile is where and how an upstream serves a version's tarball.
type upstreamFile struct {
	URL    string
	Size   int64
	SHA256 string
}

func isHex(s string, n int) bool { return len(s) == n && strings.Trim(s, "0123456789abcdef") == "" }

// upstreamTarball reads the upstream's description of a version (written as the upstream writes it): the
// tarball's URL, which must be on the upstream's host or a file host, its size, and its SHA-256 when the upstream
// gives one (as this server does; the Supermarket gives none).
func (h *handler) upstreamTarball(ctx context.Context, rp *repo.Repository, up remote.Upstream, name, written, version string) (upstreamFile, error) {
	link := apiRoot(rp) + "/api/v1/cookbooks/" + url.PathEscape(name) + "/versions/" + url.PathEscape(written)
	b, _, err := h.svc.Fetcher.Fetch(ctx, up, link, maxVersionDoc)
	if err != nil {
		return upstreamFile{}, err
	}
	var d struct {
		Version string `json:"version"`
		File    string `json:"file"`
		Size    int64  `json:"tarball_file_size"`
		SHA256  string `json:"tarball_sha256"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return upstreamFile{}, fmt.Errorf("%w: %s %s: the upstream's version is not JSON", remote.ErrUpstream, name, written)
	}
	if c, ok := canonicalVersion(d.Version); !ok || c != version || strings.Contains(d.Version, "_") {
		return upstreamFile{}, fmt.Errorf("%w: the upstream answered version %q for %s %s", remote.ErrUpstream, d.Version, name, version)
	}
	f := upstreamFile{Size: d.Size, SHA256: strings.ToLower(d.SHA256)}
	if f.URL, err = fileLink(rp, d.File); err != nil {
		return upstreamFile{}, err
	}
	if f.Size < 0 || f.Size > maxArchive {
		return upstreamFile{}, fmt.Errorf("%w: %s %s: the upstream gives a size of %d", remote.ErrUpstream, name, version, f.Size)
	}
	if f.SHA256 != "" && !isHex(f.SHA256, 64) {
		return upstreamFile{}, fmt.Errorf("%w: %s %s: the upstream gives an invalid SHA-256", remote.ErrUpstream, name, version)
	}
	return f, nil
}

// remoteArchive returns a remote version's tarball: cached, or fetched once from where the upstream says, and kept
// (a version never changes). Before it is kept, the tarball is checked against the size and any SHA-256 the
// upstream gives, and read as a share is: it must be a cookbook tarball without links whose metadata names this
// cookbook and version.
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, name, version string) (*artifact.Artifact, error) {
	p := archivePath(name, version)
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	u, err := h.remoteUniverse(ctx, rp)
	if err != nil {
		return nil, err
	}
	e, ok := u.Cookbooks[name][version]
	if !ok {
		return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, name, version)
	}
	up, err := h.upstream(rp)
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
	fetch := func(ctx context.Context, conn db.Conn) error {
		f, err := h.upstreamTarball(ctx, rp, up, name, cmp.Or(e.Version, version), version)
		if err != nil {
			return err
		}
		dl := up
		if fu, err := url.Parse(f.URL); err != nil || origin(fu) != hostOrigin(rp.Remote.URL) {
			dl.Username, dl.Password = "", "" // the upstream's credentials go to its own host only
		}
		exp := blob.Expect{Size: -1, MaxSize: maxArchive}
		if f.Size > 0 {
			exp.Size = f.Size
		}
		if f.SHA256 != "" {
			exp.Digest = "sha256:" + f.SHA256
		}
		upl, _, err := h.svc.Fetcher.Download(ctx, dl, f.URL, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer upl.Discard(ctx)
		m, err := uploadedMetadata(ctx, upl)
		if err == nil && (m.Name != name || m.Version != version) {
			err = fmt.Errorf("its metadata names %s %s", m.Name, m.Version)
		}
		if err != nil {
			return fmt.Errorf("%w: the upstream's tarball of %s %s: %v", remote.ErrUpstream, name, version, err) //nolint:errorlint // reported, not matched
		}
		b, _ := json.Marshal(m)
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, upl, artifact.PutOptions{ContentType: "application/gzip",
			Metadata: b, Package: &artifact.Package{PURL: purl(name, version)}}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", upl.Digest, "size", upl.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

func hostOrigin(s string) string {
	if u, err := url.Parse(s); err == nil {
		return origin(u)
	}
	return ""
}
