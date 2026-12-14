// SPDX-License-Identifier: Apache-2.0

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	maxMetadata        = 16 << 20
	maxArchive         = 1 << 30
	// upstreamPage and maxPages bound the version pages read from an upstream (100 versions each).
	upstreamPage = 100
	maxPages     = 100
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

// apiRoot is the upstream's API root (remote.url, such as https://galaxy.ansible.com/api/).
func apiRoot(rp *repo.Repository) string { return strings.TrimSuffix(rp.Remote.URL, "/") + "/" }

func allowed(cfg *repo.RemoteConfig, c coll) bool {
	p := c.ns + "/" + c.name + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

// cachedDoc returns a document made from upstream answers and cached at p: cached for the metadata TTL, made once
// across the cluster when missing or older, and served from cache when the upstream is unreachable.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p string, build func(context.Context, remote.Upstream) ([]byte, error)) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	var cached []byte
	if a != nil {
		if cached, err = h.read(ctx, a, maxMetadata); err != nil {
			return nil, err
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
		b, err := build(ctx, up)
		if err != nil {
			return err
		}
		if len(b) > maxMetadata {
			return fmt.Errorf("%w: %s is larger than %d MiB", remote.ErrUpstream, p, maxMetadata>>20)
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

// sameHost resolves an upstream link against base and accepts it only on base's host and scheme: pagination links
// are paths on the upstream's own server.
func sameHost(base, link string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u, err := b.Parse(link)
	if err != nil || u.Host != b.Host || u.Scheme != b.Scheme {
		return "", fmt.Errorf("%w: the upstream links %q, not on its own host", remote.ErrUpstream, link)
	}
	return u.String(), nil
}

// remoteVersions returns an upstream collection's versions, read through all its pages.
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository, c coll) ([]listed, error) {
	if !allowed(rp.Remote, c) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, c)
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/remote/"+c.ns+"/"+c.name+"/versions.json", func(ctx context.Context, up remote.Upstream) ([]byte, error) {
		link := fmt.Sprintf("%sv3/collections/%s/%s/versions/?limit=%d", apiRoot(rp), c.ns, c.name, upstreamPage)
		out := []listed{}
		for range maxPages {
			b, _, err := h.svc.Fetcher.Fetch(ctx, up, link, maxMetadata)
			if err != nil {
				return nil, err
			}
			var page struct {
				Links struct {
					Next *string `json:"next"`
				} `json:"links"`
				Data []listed `json:"data"`
			}
			if err := json.Unmarshal(b, &page); err != nil || page.Data == nil || len(page.Data) > upstreamPage {
				return nil, fmt.Errorf("%w: %s: not a page of at most %d versions", remote.ErrUpstream, c, upstreamPage)
			}
			for _, v := range page.Data {
				if versionRE.MatchString(v.Version) {
					out = append(out, v)
				}
			}
			if page.Links.Next == nil || *page.Links.Next == "" {
				if len(out) == 0 {
					// Never replace a cached list with nothing the server can serve.
					return nil, fmt.Errorf("%w: %s: no usable version", remote.ErrUpstream, c)
				}
				return json.Marshal(map[string]any{"versions": out})
			}
			if link, err = sameHost(link, *page.Links.Next); err != nil {
				return nil, err
			}
		}
		return nil, fmt.Errorf("%w: %s has more than %d pages of versions", remote.ErrUpstream, c, maxPages)
	})
	if err != nil {
		return nil, err
	}
	var d struct {
		Versions []listed `json:"versions"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return d.Versions, nil
}

// remoteDetail returns what an upstream says of a version: its archive's location, SHA-256 and size, and its
// dependencies.
func (h *handler) remoteDetail(ctx context.Context, rp *repo.Repository, c coll, v string) (*detail, error) {
	if !allowed(rp.Remote, c) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, c)
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/remote/"+c.ns+"/"+c.name+"/"+v+".json", func(ctx context.Context, up remote.Upstream) ([]byte, error) {
		link := fmt.Sprintf("%sv3/collections/%s/%s/versions/%s/", apiRoot(rp), c.ns, c.name, v)
		b, _, err := h.svc.Fetcher.Fetch(ctx, up, link, maxMetadata)
		if err != nil {
			return nil, err
		}
		var u struct {
			Version   string `json:"version"`
			Namespace struct {
				Name string `json:"name"`
			} `json:"namespace"`
			Collection struct {
				Name string `json:"name"`
			} `json:"collection"`
			DownloadURL string `json:"download_url"`
			Artifact    struct {
				SHA256 string `json:"sha256"`
				Size   int64  `json:"size"`
			} `json:"artifact"`
			Metadata struct {
				Dependencies map[string]string `json:"dependencies"`
			} `json:"metadata"`
			Created time.Time `json:"created_at"`
		}
		if err := json.Unmarshal(b, &u); err != nil {
			return nil, fmt.Errorf("%w: %s %s: not a version: %v", remote.ErrUpstream, c, v, err) //nolint:errorlint // reported
		}
		sum := strings.ToLower(u.Artifact.SHA256)
		switch {
		case u.Namespace.Name != c.ns || u.Collection.Name != c.name || u.Version != v:
			return nil, fmt.Errorf("%w: asked for %s %s, the upstream answered for %s.%s %s", remote.ErrUpstream, c, v,
				u.Namespace.Name, u.Collection.Name, u.Version)
		case len(sum) != 64 || strings.Trim(sum, "0123456789abcdef") != "" || u.DownloadURL == "":
			return nil, fmt.Errorf("%w: %s %s: no archive SHA-256 or download URL", remote.ErrUpstream, c, v)
		}
		dl, err := sameHostOrFileHost(rp, link, u.DownloadURL)
		if err != nil {
			return nil, err
		}
		return json.Marshal(detail{Version: v, SHA256: sum, Size: u.Artifact.Size, Dependencies: u.Metadata.Dependencies,
			Created: u.Created, DownloadURL: dl})
	})
	if err != nil {
		return nil, err
	}
	var d detail
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// sameHostOrFileHost accepts an archive's location on the upstream's host, or over https on a host
// remote.fileHosts lists, so an upstream cannot point the server at an arbitrary, possibly internal, address.
func sameHostOrFileHost(rp *repo.Repository, base, link string) (string, error) {
	if u, err := sameHost(base, link); err == nil {
		return u, nil
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || !slices.Contains(rp.Remote.FileHosts, u.Host) {
		return "", fmt.Errorf("%w: the upstream links an archive at %q, which is neither on its host nor in remote.fileHosts",
			remote.ErrUpstream, link)
	}
	return u.String(), nil
}

// remoteArchive returns a remote version's archive: cached, or fetched once from where the upstream says, checked
// against the SHA-256 and size it gives, and kept (a version never changes).
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, c coll, version string) (*artifact.Artifact, error) {
	p := c.archivePath(version)
	if !allowed(rp.Remote, c) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, c)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	d, err := h.remoteDetail(ctx, rp, c, version)
	if err != nil {
		return nil, err
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(d.DownloadURL); err != nil || u.Host != hostOf(rp.Remote.URL) {
		up.Username, up.Password = "", "" // the upstream's credentials go to its own host only
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		exp := blob.Expect{Size: -1, Digest: "sha256:" + d.SHA256, MaxSize: maxArchive}
		if d.Size > 0 {
			exp.Size = d.Size
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, d.DownloadURL, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		b, _ := json.Marshal(meta{Dependencies: d.Dependencies})
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/gzip",
			Metadata: b, Package: &artifact.Package{PURL: c.purl(version)}}); err != nil {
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

func hostOf(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Host
	}
	return ""
}
