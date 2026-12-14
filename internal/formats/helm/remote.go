// SPDX-License-Identifier: Apache-2.0

package helm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long a cached upstream index is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// permanent marks cached files that never change upstream (a chart version's archive).
const permanent time.Duration = -1

const (
	maxIndex = 128 << 20 // an upstream index.yaml; large public repositories publish tens of MiB
	maxChart = 512 << 20
	maxProv  = 1 << 20
	// keptIndexes is how many parsed upstream indexes the handler keeps in memory.
	keptIndexes = 8
)

var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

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

// allowed applies the remote's include and exclude patterns to the chart's folder.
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

// repoBase is the upstream repository's URL, ending in "/": index.yaml and relative chart URLs are below it.
func repoBase(rp *repo.Repository) string {
	return strings.TrimSuffix(strings.TrimSuffix(rp.Remote.URL, "/index.yaml"), "/") + "/"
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
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // a 502, not a 400
		}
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

// upstreamIndex is a parsed upstream index: chart versions by name, with the upstream's URLs.
type upstreamIndex struct {
	entries map[string][]map[string]any
	order   int // when it was parsed, for eviction
}

// upstreamIndex returns the remote's upstream index, cached for the metadata TTL. Parsing a large index is costly,
// so parsed indexes are kept in memory by digest.
func (h *handler) upstreamIndex(ctx context.Context, rp *repo.Repository) (*upstreamIndex, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	a, err := h.cached(ctx, rp, up, dirMeta+"/index.yaml", repoBase(rp)+"index.yaml", metadataTTL(rp),
		blob.Expect{Size: -1, MaxSize: maxIndex}, artifact.PutOptions{ContentType: "application/x-yaml"})
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	idx := h.parsed[a.Digest]
	h.mu.Unlock()
	if idx != nil {
		return idx, nil
	}
	// Concurrent misses parse the index once: a large one takes seconds and much memory.
	v, err, _ := h.parsing.Do(a.Digest, func() (any, error) { return h.parseIndex(context.WithoutCancel(ctx), a) })
	if err != nil {
		return nil, err
	}
	return v.(*upstreamIndex), nil
}

// parseIndex parses a cached upstream index and keeps it in memory, forgetting the oldest past keptIndexes.
func (h *handler) parseIndex(ctx context.Context, a *artifact.Artifact) (*upstreamIndex, error) {
	h.mu.Lock()
	idx := h.parsed[a.Digest]
	h.mu.Unlock()
	if idx != nil {
		return idx, nil // parsed while this call waited to start
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	var doc struct {
		Entries map[string][]map[string]any `yaml:"entries"`
	}
	if err := yaml.NewDecoder(io.LimitReader(rc, maxIndex)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: invalid index.yaml from the upstream: %v", remote.ErrUpstream, err) //nolint:errorlint // upstream data
	}
	idx = &upstreamIndex{entries: map[string][]map[string]any{}}
	for name, vs := range doc.Entries {
		if !validName(name) {
			continue
		}
		for _, fields := range vs {
			// Versions this server can name in a download URL; the entry must name the chart it is listed under.
			if v, _ := fields["version"].(string); validVersion(v) && fields["name"] == name {
				idx.entries[name] = append(idx.entries[name], fields)
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	idx.order = h.seq
	if len(h.parsed) >= keptIndexes { // forget the oldest
		oldest := ""
		for d, old := range h.parsed {
			if oldest == "" || old.order < h.parsed[oldest].order {
				oldest = d
			}
		}
		delete(h.parsed, oldest)
	}
	h.parsed[a.Digest] = idx
	return idx, nil
}

// chartSource decides how a chart the upstream index lists is fetched. Indexes may serve charts from another host
// (GitHub releases, a CDN), but only from hosts the remote allows (remote.fileHosts), so an index cannot point the
// server at an arbitrary, possibly internal, address. From another host, a chart needs a digest in the index, is
// never fetched over plain http from an https upstream, and gets none of the upstream's credentials.
func chartSource(rp *repo.Repository, up remote.Upstream, link, digest string) (string, remote.Upstream, error) {
	base, err := url.Parse(repoBase(rp))
	if err != nil {
		return "", up, err
	}
	ref, err := url.Parse(link)
	if err != nil {
		return "", up, fmt.Errorf("%w: invalid chart URL", remote.ErrUpstream)
	}
	u := base.ResolveReference(ref)
	u.User = nil
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", up, fmt.Errorf("%w: invalid chart URL", remote.ErrUpstream)
	}
	if u.Host != base.Host {
		if !slices.Contains(rp.Remote.FileHosts, u.Host) {
			return "", up, fmt.Errorf("%w: the upstream lists a chart on %s, which remote.fileHosts does not list", remote.ErrUpstream, u.Host)
		}
		if digest == "" {
			return "", up, fmt.Errorf("%w: the upstream lists a chart on another host without a digest", remote.ErrUpstream)
		}
		if u.Scheme != "https" && base.Scheme == "https" {
			return "", up, fmt.Errorf("%w: the upstream lists a chart over plain http on another host", remote.ErrUpstream)
		}
		up.Username, up.Password = "", ""
	} else if base.Scheme == "https" {
		u.Scheme = "https"
	}
	return u.String(), up, nil
}

// remoteChart returns a chart version's archive (checked against the index digest when it lists one) or
// provenance file from the upstream, cached for good.
func (h *handler) remoteChart(ctx context.Context, rp *repo.Repository, name, version string, prov bool) (*artifact.Artifact, error) {
	p := chartPath(name, version)
	if prov {
		p += ".prov"
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	idx, err := h.upstreamIndex(ctx, rp)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(idx.entries[name], func(f map[string]any) bool { return f["version"] == version })
	if i < 0 {
		return nil, fmt.Errorf("%w: chart %s %s", artifact.ErrNotFound, name, version)
	}
	fields := idx.entries[name][i]
	var link string
	if urls, _ := fields["urls"].([]any); len(urls) > 0 {
		link, _ = urls[0].(string)
	}
	digest, _ := fields["digest"].(string)
	if digest = strings.TrimPrefix(strings.ToLower(digest), "sha256:"); digest != "" && !digestRE.MatchString(digest) {
		// Fail closed: a chart is kept for good, and without its digest it could be an upstream error page.
		return nil, fmt.Errorf("%w: the upstream lists chart %s %s with an invalid digest", remote.ErrUpstream, name, version)
	}
	if link == "" {
		return nil, fmt.Errorf("%w: the upstream lists chart %s %s without a URL", remote.ErrUpstream, name, version)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	src, up, err := chartSource(rp, up, link, digest)
	if err != nil {
		return nil, err
	}
	if prov {
		return h.cached(ctx, rp, up, p, src+".prov", permanent, blob.Expect{Size: -1, MaxSize: maxProv},
			artifact.PutOptions{ContentType: "application/pgp-signature", Package: &artifact.Package{PURL: purlOf(name, version)}})
	}
	exp := blob.Expect{Size: -1, MaxSize: maxChart}
	if digest != "" {
		exp.Digest = "sha256:" + digest
	}
	return h.cached(ctx, rp, up, p, src, permanent, exp,
		artifact.PutOptions{ContentType: "application/gzip", Package: &artifact.Package{PURL: purlOf(name, version)}})
}
