// SPDX-License-Identifier: Apache-2.0

package cargo

import (
	"bufio"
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

// defaultMetadataTTL is how long a cached configuration or index file is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// permanent marks cached files that never change upstream (a version's crate).
const permanent time.Duration = -1

const (
	maxMeta  = 16 << 20 // an index file or configuration
	maxCrate = 1 << 30
)

// defaultFileHosts are where well-known registries serve crates, for remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{"index.crates.io": {"static.crates.io"}}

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

// allowed applies the remote's include and exclude patterns to the crate's folded folder.
func allowed(cfg *repo.RemoteConfig, name string) bool {
	p := fold(name) + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

// indexBase is the upstream's sparse index root (the URL cargo uses after sparse+), ending in "/".
func indexBase(rp *repo.Repository) string {
	return strings.TrimSuffix(rp.Remote.URL, "/") + "/"
}

// cached returns the upstream document src stored at p: cached, or fetched once across the cluster when missing
// or older than ttl. A stale copy is served when the upstream is unreachable.
func (h *handler) cached(ctx context.Context, rp *repo.Repository, up remote.Upstream, p, src string, ttl time.Duration,
	exp blob.Expect, opts artifact.PutOptions) (*artifact.Artifact, error) {
	fresh := func(a *artifact.Artifact) bool { return ttl == permanent || time.Since(a.UpdatedAt) < ttl }
	cachedA, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if cachedA != nil && (fresh(cachedA) || rp.Remote.Offline) {
		return cachedA, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, _, err := h.svc.Fetcher.Download(ctx, up, src, exp)
		if err != nil {
			return err
		}
		opts.Overwrite = true
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		if opts.Package != nil && h.svc.Gate != nil {
			h.svc.Gate.Changed()
		}
		return nil
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, cachedA != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if cachedA != nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
			return cachedA, nil
		}
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, maxMeta))
}

// remoteIndex returns a crate's entries from the upstream's sparse index, cached for the metadata TTL.
func (h *handler) remoteIndex(ctx context.Context, rp *repo.Repository, folder string) ([]line, bool, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return nil, false, err
	}
	a, err := h.cached(ctx, rp, up, folder+"/"+dirMeta+"/index", indexBase(rp)+indexPath(folder), metadataTTL(rp),
		blob.Expect{Size: -1, MaxSize: maxMeta}, artifact.PutOptions{ContentType: "text/plain; charset=utf-8"})
	if isNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	b, err := h.read(ctx, a)
	if err != nil {
		return nil, false, err
	}
	return parseIndex(b, folder), true, nil
}

// parseIndex reads the entries of a crate's index file (one JSON object per line) that name the crate (name, in
// any case) with a valid version and checksum; other lines are left out.
func parseIndex(b []byte, name string) []line {
	var ls []line
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), maxMeta)
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		var e struct {
			Name   string `json:"name"`
			Vers   string `json:"vers"`
			Cksum  string `json:"cksum"`
			Yanked bool   `json:"yanked"`
		}
		if len(raw) == 0 || json.Unmarshal(raw, &e) != nil || !strings.EqualFold(e.Name, name) {
			continue
		}
		v, ok := version(e.Vers)
		if !ok || len(e.Cksum) != 64 {
			continue
		}
		ls = append(ls, line{vers: v, full: e.Vers, cksum: strings.ToLower(e.Cksum), yanked: e.Yanked, raw: slices.Clone(raw)})
	}
	return ls
}

// downloadURL builds the upstream's download URL for a version from its configuration's dl template, and decides
// which credentials go with it. Crates may come from another host (crates.io serves them from static.crates.io),
// but only from hosts the remote allows (remote.fileHosts), never over plain http from an https index, and
// without the upstream's credentials: a configuration cannot point the server at an arbitrary address. The crate
// is checked against the checksum in the index either way.
func (h *handler) downloadURL(ctx context.Context, rp *repo.Repository, up remote.Upstream, l line) (string, remote.Upstream, error) {
	a, err := h.cached(ctx, rp, up, dirMeta+"/config.json", indexBase(rp)+"config.json", metadataTTL(rp),
		blob.Expect{Size: -1, MaxSize: maxMeta}, artifact.PutOptions{ContentType: "application/json"})
	if err != nil {
		return "", up, err
	}
	b, err := h.read(ctx, a)
	if err != nil {
		return "", up, err
	}
	var cfg struct {
		DL string `json:"dl"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil || cfg.DL == "" {
		return "", up, fmt.Errorf("%w: the upstream's config.json has no dl", remote.ErrUpstream)
	}
	name := l.rawName()
	prefix := indexPath(name)
	prefix = prefix[:strings.LastIndex(prefix, "/")]
	dl := cfg.DL
	if !strings.Contains(dl, "{crate}") && !strings.Contains(dl, "{version}") && !strings.Contains(dl, "{prefix}") &&
		!strings.Contains(dl, "{lowerprefix}") && !strings.Contains(dl, "{sha256-checksum}") {
		dl = strings.TrimSuffix(dl, "/") + "/{crate}/{version}/download"
	}
	dl = strings.NewReplacer("{crate}", url.PathEscape(name), "{version}", url.PathEscape(l.full), "{prefix}", prefix,
		"{lowerprefix}", strings.ToLower(prefix), "{sha256-checksum}", l.cksum).Replace(dl)
	base, err := url.Parse(indexBase(rp))
	if err != nil {
		return "", up, err
	}
	u, err := url.Parse(dl)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", up, fmt.Errorf("%w: invalid download URL", remote.ErrUpstream)
	}
	u.User = nil
	if u.Host != base.Host {
		hosts := rp.Remote.FileHosts
		if len(hosts) == 0 {
			hosts = defaultFileHosts[base.Host]
		}
		if !slices.Contains(hosts, u.Host) {
			return "", up, fmt.Errorf("%w: the upstream serves crates from %s, which remote.fileHosts does not list", remote.ErrUpstream, u.Host)
		}
		if u.Scheme != "https" && base.Scheme == "https" {
			return "", up, fmt.Errorf("%w: the upstream serves crates over plain http from another host", remote.ErrUpstream)
		}
		up.Username, up.Password = "", ""
	} else if base.Scheme == "https" {
		u.Scheme = "https"
	}
	return u.String(), up, nil
}

// rawName is the crate's name as its index entry spells it.
func (l line) rawName() string {
	var e struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(l.raw, &e)
	return e.Name
}

// remoteCrate returns a version's crate from the upstream, checked against its index checksum and cached for good.
func (h *handler) remoteCrate(ctx context.Context, rp *repo.Repository, name, ver string) (*artifact.Artifact, error) {
	p := cratePath(name, ver)
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	ls, found, err := h.remoteIndex(ctx, rp, strings.ToLower(name))
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ls, func(l line) bool { return l.vers == ver })
	if !found || i < 0 {
		return nil, fmt.Errorf("%w: crate %s@%s", artifact.ErrNotFound, name, ver)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	src, up, err := h.downloadURL(ctx, rp, up, ls[i])
	if err != nil {
		return nil, err
	}
	return h.cached(ctx, rp, up, p, src, permanent, blob.Expect{Size: -1, MaxSize: maxCrate, Digest: "sha256:" + ls[i].cksum},
		artifact.PutOptions{ContentType: "application/gzip", Package: &artifact.Package{PURL: purlOf(ls[i].rawName(), ver)}})
}
