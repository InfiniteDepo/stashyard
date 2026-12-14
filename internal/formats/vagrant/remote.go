// SPDX-License-Identifier: Apache-2.0

package vagrant

import (
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // vagrant's checksum types; checked, never trusted alone
	"crypto/sha1" //nolint:gosec // as above
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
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
	maxMetadata        = 16 << 20
	maxBox             = 64 << 30
)

// checksumTypes are the checksum types vagrant verifies, and the hashes this server checks a box file with.
var checksumTypes = map[string]func() hash.Hash{"md5": md5.New, "sha1": sha1.New, "sha256": sha256.New,
	"sha384": sha512.New384, "sha512": sha512.New}

// remoteMeta is what a remote's box metadata is cached as: its released versions, each provider's upstream URL.
type remoteMeta struct {
	Description string          `json:"description"`
	Versions    []listedVersion `json:"versions"`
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

func allowed(cfg *repo.RemoteConfig, b box) bool {
	p := b.prefix()
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

func remoteDocPath(b box) string { return dirMeta + "/remote/" + b.org + "/" + b.name + ".json" }

// remoteMetadata returns a box's metadata from the upstream: cached for the metadata TTL, fetched once across the
// cluster when missing or older, and served from cache when the upstream is unreachable.
func (h *handler) remoteMetadata(ctx context.Context, rp *repo.Repository, b box) (*remoteMeta, error) {
	if !allowed(rp.Remote, b) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, b)
	}
	p := remoteDocPath(b)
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
	raw := cached
	switch {
	case a != nil && (fresh(a) || rp.Remote.Offline):
	case rp.Remote.Offline:
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	default:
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
			m, err := h.fetchMetadata(ctx, rp, up, b)
			if err != nil {
				return err
			}
			body, err := json.Marshal(m)
			if err != nil {
				return err
			}
			if len(body) > maxMetadata {
				return fmt.Errorf("%w: %s's metadata is larger than %d MiB", remote.ErrUpstream, b, maxMetadata>>20)
			}
			u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(body), blob.Expect{Size: int64(len(body))})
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
		} else {
			if a, err = h.svc.Artifacts.Get(ctx, rp.ID, p); err != nil {
				return nil, err
			}
			if raw, err = h.read(ctx, a, maxMetadata); err != nil {
				return nil, err
			}
		}
	}
	var m remoteMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return &m, nil
}

// upstreamBox is a box's metadata as Vagrant Cloud gives it.
type upstreamBox struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Short       string `json:"short_description"`
	Versions    []struct {
		Version     string `json:"version"`
		Status      string `json:"status"`
		Description string `json:"description_markdown"`
		Providers   []struct {
			Name                string `json:"name"`
			URL                 string `json:"url"`
			Checksum            string `json:"checksum"`
			ChecksumType        string `json:"checksum_type"`
			Architecture        string `json:"architecture"`
			DefaultArchitecture *bool  `json:"default_architecture"`
		} `json:"providers"`
	} `json:"versions"`
}

// fetchMetadata reads a box's metadata from the upstream and keeps the providers this server can serve: a box file
// on the upstream's host or a remote.fileHosts host, with a checksum it can verify.
func (h *handler) fetchMetadata(ctx context.Context, rp *repo.Repository, up remote.Upstream, b box) (*remoteMeta, error) {
	src := strings.TrimSuffix(rp.Remote.URL, "/") + "/api/v2/vagrant/" + b.org + "/" + b.name
	up.Header = http.Header{"Accept": {"application/json"}}
	raw, _, err := h.svc.Fetcher.Fetch(ctx, up, src, maxMetadata)
	if err != nil {
		return nil, err
	}
	var ub upstreamBox
	if err := json.Unmarshal(raw, &ub); err != nil {
		return nil, fmt.Errorf("%w: %s: not box metadata: %v", remote.ErrUpstream, b, err) //nolint:errorlint // reported
	}
	if !strings.EqualFold(ub.Name, b.String()) {
		return nil, fmt.Errorf("%w: asked for %s, the upstream answered with %q", remote.ErrUpstream, b, ub.Name)
	}
	m := &remoteMeta{Description: nonEmpty(ub.Description, ub.Short), Versions: []listedVersion{}}
	seen := map[string]bool{}
	skipped := 0
	var lastSkip error
	for _, v := range ub.Versions {
		if (v.Status != "" && v.Status != "active") || !versionRE.MatchString(v.Version) || seen[v.Version] {
			continue
		}
		seen[v.Version] = true
		lv := listedVersion{Version: v.Version, Description: v.Description}
		have := map[string]bool{}
		for _, p := range v.Providers {
			arch := nonEmpty(p.Architecture, "unknown")
			ct, sum := strings.ToLower(p.ChecksumType), strings.ToLower(p.Checksum)
			if !providerRE.MatchString(p.Name) || !archRE.MatchString(arch) || have[p.Name+"\x00"+arch] {
				continue
			}
			if !validChecksum(ct, sum) {
				skipped++
				continue
			}
			link, err := boxLocation(rp, p.URL)
			if err != nil {
				skipped, lastSkip = skipped+1, err
				continue
			}
			have[p.Name+"\x00"+arch] = true
			def := p.DefaultArchitecture == nil || *p.DefaultArchitecture
			lv.Providers = append(lv.Providers, listedProvider{Name: p.Name, Architecture: arch, DefaultArchitecture: def,
				Checksum: sum, ChecksumType: ct, URL: link, Proxied: true})
		}
		if len(lv.Providers) > 0 {
			m.Versions = append(m.Versions, lv)
		}
	}
	if skipped > 0 {
		h.svc.Log.Warn("box files skipped: no checksum this server can check, or not on the upstream's host or remote.fileHosts",
			"repo", rp.Name, "box", b.String(), "skipped", skipped, "err", lastSkip)
	}
	if len(m.Versions) == 0 {
		// Never replace a cached copy with nothing the server can serve.
		return nil, fmt.Errorf("%w: %s: no usable version", remote.ErrUpstream, b)
	}
	return m, nil
}

func validChecksum(typ, sum string) bool {
	f, ok := checksumTypes[typ]
	if !ok {
		return false
	}
	raw, err := hex.DecodeString(sum)
	return err == nil && len(raw) == f().Size()
}

// boxLocation accepts a box file's location over https (or the upstream's own scheme) on the upstream's host, or
// over https on a host remote.fileHosts lists, so an upstream cannot point the server at an arbitrary, possibly
// internal, address.
func boxLocation(rp *repo.Repository, link string) (string, error) {
	base, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: %q is not a URL", remote.ErrUpstream, link)
	}
	if u.Host == base.Host && (u.Scheme == base.Scheme || u.Scheme == "https") {
		return u.String(), nil
	}
	if u.Scheme == "https" && slices.Contains(rp.Remote.FileHosts, u.Host) {
		return u.String(), nil
	}
	return "", fmt.Errorf("%w: the upstream links a box file at %q, which is neither on its host nor in remote.fileHosts",
		remote.ErrUpstream, link)
}

// remoteBox returns a remote provider's box file: cached, or fetched once from where the upstream says, checked
// against its checksum, and kept (a released version's box file does not change).
func (h *handler) remoteBox(ctx context.Context, rp *repo.Repository, b box, v, prov, arch string) (*artifact.Artifact, error) {
	p := b.filePath(v, prov, arch)
	if !allowed(rp.Remote, b) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, b)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	m, err := h.remoteMetadata(ctx, rp, b)
	if err != nil {
		return nil, err
	}
	var lp *listedProvider
	for _, x := range m.Versions {
		if x.Version == v {
			if i := slices.IndexFunc(x.Providers, func(y listedProvider) bool { return y.Name == prov && y.Architecture == arch }); i >= 0 {
				lp = &x.Providers[i]
			}
		}
	}
	if lp == nil {
		return nil, fmt.Errorf("%w: %s %s has no %s for %s", artifact.ErrNotFound, b, v, prov, arch)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(lp.URL); err != nil || u.Host != hostOf(rp.Remote.URL) {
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
		exp := blob.Expect{Size: -1, MaxSize: maxBox}
		want, _ := hex.DecodeString(lp.Checksum)
		if lp.ChecksumType == "sha256" {
			exp.Digest = "sha256:" + lp.Checksum
		} else {
			exp.Checksums = []blob.Checksum{{Name: lp.ChecksumType, New: checksumTypes[lp.ChecksumType], Sum: want}}
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, lp.URL, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream",
			Package: &artifact.Package{PURL: b.purl(v)}}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	h.gateChanged()
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

func hostOf(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Host
	}
	return ""
}
