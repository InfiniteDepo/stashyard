// SPDX-License-Identifier: Apache-2.0

package puppet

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
	// upstreamPage and maxPages bound the release pages read from an upstream (100 releases each).
	upstreamPage = 100
	maxPages     = 100
	// excludedFields are the large fields of a release left out of an upstream's answers, as puppet does.
	excludedFields = "readme changelog license reference tasks plans"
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

// apiRoot is the upstream's URL (remote.url, such as https://forgeapi.puppet.com), which the API's paths are
// appended to, as puppet does.
func apiRoot(rp *repo.Repository) string { return strings.TrimSuffix(rp.Remote.URL, "/") }

func allowed(cfg *repo.RemoteConfig, m mod) bool {
	p := m.owner + "/" + m.name + "/"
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

// upstreamLink resolves a link an upstream gives: a path is appended to the upstream's URL, as clients do; a full
// URL is accepted only on the upstream's own host and scheme.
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
	if err != nil || u.Host != b.Host || u.Scheme != b.Scheme || u.User != nil {
		return "", fmt.Errorf("%w: the upstream links %q, not on its own host", remote.ErrUpstream, link)
	}
	return u.String(), nil
}

// fileLink resolves where an upstream serves a release's file: on its host, or over https on a host
// remote.fileHosts lists, so an upstream cannot point the server at an arbitrary, possibly internal, address.
func fileLink(rp *repo.Repository, link string) (string, error) {
	if u, err := upstreamLink(rp, link); err == nil {
		return u, nil
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || !slices.Contains(rp.Remote.FileHosts, u.Host) {
		return "", fmt.Errorf("%w: the upstream links a file at %q, which is neither on its host nor in remote.fileHosts",
			remote.ErrUpstream, link)
	}
	return u.String(), nil
}

// upstreamRelease is a release as the Forge API gives it.
type upstreamRelease struct {
	Slug    string          `json:"slug"`
	Version string          `json:"version"`
	Module  json.RawMessage `json:"module"`
	// Metadata is the release's metadata.json.
	Metadata   json.RawMessage `json:"metadata"`
	FileURI    string          `json:"file_uri"`
	FileSize   int64           `json:"file_size"`
	FileMD5    string          `json:"file_md5"`
	FileSHA256 string          `json:"file_sha256"`
	CreatedAt  string          `json:"created_at"`
	DeletedAt  *string         `json:"deleted_at"`
}

// forgeTime reads a Forge timestamp ("2006-01-02 15:04:05 -0700"), or RFC 3339.
func forgeTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05 -0700", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func isHex(s string, n int) bool { return len(s) == n && strings.Trim(s, "0123456789abcdef") == "" }

// check reads an upstream release of m as a release this server serves, or says why it is left out.
func (u upstreamRelease) check(rp *repo.Repository, m mod) (release, error) {
	var md struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	_ = json.Unmarshal(u.Metadata, &md)
	var mr struct {
		DeprecatedAt *string `json:"deprecated_at"`
	}
	_ = json.Unmarshal(u.Module, &mr)
	sum, md5sum := strings.ToLower(u.FileSHA256), strings.ToLower(u.FileMD5)
	got, _ := parseModule(md.Name)
	switch {
	case u.DeletedAt != nil:
		return release{}, errors.New("deleted")
	case !versionRE.MatchString(u.Version) || md.Version != u.Version || !strings.EqualFold(u.Slug, m.slug(u.Version)) || got != m:
		return release{}, fmt.Errorf("the upstream answered %q (%s %s) for %s", u.Slug, md.Name, md.Version, m)
	case !isHex(sum, 64) || u.FileURI == "":
		return release{}, errors.New("no file SHA-256 or file URI")
	}
	if !isHex(md5sum, 32) {
		md5sum = ""
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, u.Metadata); err != nil {
		return release{}, err
	}
	fl, err := fileLink(rp, u.FileURI)
	if err != nil {
		return release{}, err
	}
	rel := release{Version: u.Version, Metadata: compact.Bytes(), SHA256: sum, MD5: md5sum, Size: u.FileSize,
		Created: forgeTime(u.CreatedAt), FileURL: fl}
	if mr.DeprecatedAt != nil {
		rel.Deprecated = *mr.DeprecatedAt
	}
	return rel, nil
}

// remoteReleases returns an upstream module's releases, read through all their pages.
func (h *handler) remoteReleases(ctx context.Context, rp *repo.Repository, m mod) ([]release, error) {
	if !allowed(rp.Remote, m) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, m)
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/remote/"+m.String()+".json", func(ctx context.Context, up remote.Upstream) ([]byte, error) {
		q := url.Values{"module": {m.String()}, "limit": {fmt.Sprint(upstreamPage)}, "sort_by": {"version"},
			"exclude_fields": {excludedFields}}
		link := apiRoot(rp) + "/v3/releases?" + q.Encode()
		out := []release{}
		for range maxPages {
			b, _, err := h.svc.Fetcher.Fetch(ctx, up, link, maxMetadata)
			if err != nil {
				return nil, err
			}
			var page struct {
				Pagination struct {
					Next *string `json:"next"`
				} `json:"pagination"`
				Results []upstreamRelease `json:"results"`
			}
			if err := json.Unmarshal(b, &page); err != nil || page.Results == nil || len(page.Results) > upstreamPage {
				return nil, fmt.Errorf("%w: %s: not a page of at most %d releases", remote.ErrUpstream, m, upstreamPage)
			}
			for _, u := range page.Results {
				rel, err := u.check(rp, m)
				if err != nil {
					h.svc.Log.Debug("upstream release left out", "repo", rp.Name, "module", m.String(), "slug", u.Slug, "err", err)
					continue
				}
				out = append(out, rel)
			}
			if page.Pagination.Next == nil || *page.Pagination.Next == "" {
				if len(out) == 0 {
					// Never replace a cached list with nothing the server can serve.
					return nil, fmt.Errorf("%w: module %s", remote.ErrNotFound, m)
				}
				return json.Marshal(map[string]any{"releases": out})
			}
			if link, err = upstreamLink(rp, *page.Pagination.Next); err != nil {
				return nil, err
			}
		}
		return nil, fmt.Errorf("%w: %s has more than %d pages of releases", remote.ErrUpstream, m, maxPages)
	})
	if err != nil {
		return nil, err
	}
	var d struct {
		Releases []release `json:"releases"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return d.Releases, nil
}

// remoteArchive returns a remote release's file: cached, or fetched once from where the upstream says, checked
// against the SHA-256 and size it gives, and kept (a release never changes).
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, m mod, version string) (*artifact.Artifact, error) {
	p := m.archivePath(version)
	if !allowed(rp.Remote, m) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, m)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	rs, err := h.remoteReleases(ctx, rp, m)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(rs, func(rel release) bool { return rel.Version == version })
	if i < 0 {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, m.slug(version))
	}
	rel := rs[i]
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(rel.FileURL); err != nil || u.Host != hostOf(rp.Remote.URL) {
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
		exp := blob.Expect{Size: -1, Digest: "sha256:" + rel.SHA256, MaxSize: maxArchive}
		if rel.Size > 0 {
			exp.Size = rel.Size
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, rel.FileURL, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		b, _ := json.Marshal(meta{Metadata: rel.Metadata, MD5: rel.MD5})
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/gzip",
			Metadata: b, Package: &artifact.Package{PURL: m.purl(version)}}); err != nil {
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
