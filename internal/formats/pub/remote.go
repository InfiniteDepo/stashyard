// SPDX-License-Identifier: Apache-2.0

package pub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

const (
	defaultMetadataTTL = 10 * time.Minute
	maxMetadata        = 64 << 20
	maxArchive         = 1 << 30
)

// defaultFileHosts are where well-known repositories serve archives, for remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{
	"pub.dev":          {"storage.googleapis.com", "pub.dartlang.org"},
	"pub.dartlang.org": {"pub.dev", "storage.googleapis.com"},
}

// upstreamDoc is an upstream's package listing.
type upstreamDoc struct {
	Name           string            `json:"name"`
	IsDiscontinued bool              `json:"isDiscontinued,omitempty"`
	ReplacedBy     string            `json:"replacedBy,omitempty"`
	Versions       []upstreamVersion `json:"versions"`
}

type upstreamVersion struct {
	Version       string          `json:"version"`
	Retracted     bool            `json:"retracted,omitempty"`
	ArchiveURL    string          `json:"archive_url"`
	ArchiveSHA256 string          `json:"archive_sha256,omitempty"`
	Pubspec       json.RawMessage `json:"pubspec"`
	Published     string          `json:"published,omitempty"`
}

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: fileHosts(rp),
		Header: http.Header{"Accept": {mediaType}}}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

// fileHosts lists the hosts other than the upstream's that a remote fetches archives from.
func fileHosts(rp *repo.Repository) []string {
	if len(rp.Remote.FileHosts) > 0 {
		return rp.Remote.FileHosts
	}
	if u, err := url.Parse(rp.Remote.URL); err == nil {
		return defaultFileHosts[u.Host]
	}
	return nil
}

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

// cachedDoc returns an upstream document cached at p: cached for the metadata TTL, fetched once across the cluster
// when missing or older, and served from cache when the upstream is unreachable. A document check refuses never
// replaces the cached one, and a cached copy that fails the check counts as missing.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link string, check func([]byte) error) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	var cached []byte
	if a != nil {
		if cached, err = h.read(ctx, a, maxMetadata); err != nil {
			return nil, err
		}
		if check(cached) != nil {
			a, cached = nil, nil
		}
	}
	fresh := func(a *artifact.Artifact) bool { return time.Since(a.UpdatedAt) < metadataTTL(rp) }
	if a != nil && (fresh(a) || rp.Remote.Offline) {
		return cached, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, err := h.upstream(rp)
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
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxMetadata})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		b, err := h.readUpload(ctx, u)
		if err != nil {
			return err
		}
		if err := check(b); err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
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
	return h.read(ctx, a, maxMetadata)
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func (h *handler) readUpload(ctx context.Context, u *blob.Upload) ([]byte, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, maxMetadata))
}

// checkListing accepts an upstream's listing of the package name with at least one version the server can serve.
func checkListing(name string) func([]byte) error {
	return func(b []byte) error {
		var d upstreamDoc
		if json.Unmarshal(b, &d) != nil || d.Versions == nil {
			return errors.New("not a package listing")
		}
		if d.Name != name {
			return fmt.Errorf("a listing of %q, not %q", d.Name, name)
		}
		if len(usable(d.Versions)) == 0 {
			return errors.New("a listing without a usable version")
		}
		return nil
	}
}

// usable returns the versions of a listing the server can serve: a semantic version with an archive and a pubspec.
func usable(vs []upstreamVersion) []upstreamVersion {
	var out []upstreamVersion
	for _, v := range vs {
		if versionRE.MatchString(v.Version) && v.ArchiveURL != "" && len(v.Pubspec) > 0 && string(v.Pubspec) != "null" {
			out = append(out, v)
		}
	}
	return out
}

// remoteListing returns an upstream's listing of a package, with only the versions the server can serve.
func (h *handler) remoteListing(ctx context.Context, rp *repo.Repository, name string) (*upstreamDoc, error) {
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	link := strings.TrimSuffix(rp.Remote.URL, "/") + "/api/packages/" + name
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/packages/"+name+".json", link, checkListing(name))
	if err != nil {
		return nil, err
	}
	var d upstreamDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	d.Versions = usable(d.Versions)
	return &d, nil
}

// remoteArchive returns a remote version's archive: cached, or fetched from where the upstream's listing points
// and kept (a version never changes). The listing's SHA-256 is checked.
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, name, version string) (*artifact.Artifact, error) {
	p := archivePath(name, version)
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	d, err := h.remoteListing(ctx, rp, name)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(d.Versions, func(v upstreamVersion) bool { return v.Version == version })
	if i < 0 {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	v := d.Versions[i]
	up, link, err := h.fileSource(rp, v.ArchiveURL)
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
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxArchive})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if want := strings.ToLower(v.ArchiveSHA256); want != "" && "sha256:"+want != u.Digest {
			return fmt.Errorf("%w: %s: SHA-256 %s, the listing gives %s", remote.ErrUpstream, p, strings.TrimPrefix(u.Digest, "sha256:"), want)
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/gzip",
			Package: &artifact.Package{PURL: purlOf(name, version)}}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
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

// fileSource decides how an archive the upstream's listing links is fetched: from the upstream's host with its
// credentials, or from a host remote.fileHosts lists (the defaults for pub.dev otherwise) over https, without
// them, so a listing cannot point the server at an arbitrary, possibly internal, address.
func (h *handler) fileSource(rp *repo.Repository, link string) (remote.Upstream, string, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return up, "", err
	}
	up.Header = nil
	base, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return up, "", err
	}
	u, err := url.Parse(link)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return up, "", fmt.Errorf("%w: invalid archive URL", remote.ErrUpstream)
	}
	u.User = nil
	if u.Host == base.Host {
		u.Scheme = base.Scheme
		return up, u.String(), nil
	}
	if !slices.Contains(fileHosts(rp), u.Host) {
		return up, "", fmt.Errorf("%w: the upstream links an archive on %s, which remote.fileHosts does not list", remote.ErrUpstream, u.Host)
	}
	if u.Scheme != "https" {
		return up, "", fmt.Errorf("%w: the upstream links an archive over plain http on another host", remote.ErrUpstream)
	}
	up.Username, up.Password = "", ""
	return up, u.String(), nil
}
