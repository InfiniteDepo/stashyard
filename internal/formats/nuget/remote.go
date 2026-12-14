// SPDX-License-Identifier: Apache-2.0

package nuget

import (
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

// defaultMetadataTTL is how long a cached service index or version list is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// permanent marks cached files that never change upstream (a version's package and manifest).
const permanent time.Duration = -1

const (
	maxMeta    = 8 << 20 // a service index or version list
	maxPackage = 2 << 30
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

// allowed applies the remote's include and exclude patterns to the package's folder (its lower-case ID).
func allowed(cfg *repo.RemoteConfig, id string) bool {
	p := id + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

// serviceIndexURL is the upstream's service index: the remote's URL if it names one, or <url>/v3/index.json.
func serviceIndexURL(rp *repo.Repository) string {
	u := strings.TrimSuffix(rp.Remote.URL, "/")
	if strings.HasSuffix(u, "/index.json") {
		return u
	}
	return u + "/v3/index.json"
}

// cached returns the upstream document src stored at p: cached, or fetched once across the cluster when missing
// or older than ttl. A stale copy is served when the upstream is unreachable.
func (h *handler) cached(ctx context.Context, rp *repo.Repository, up remote.Upstream, p, src string, ttl time.Duration,
	maxSize int64, opts artifact.PutOptions) (*artifact.Artifact, error) {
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
		u, _, err := h.svc.Fetcher.Download(ctx, up, src, blob.Expect{Size: -1, MaxSize: maxSize})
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

func (h *handler) readJSON(ctx context.Context, a *artifact.Artifact, v any) error {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	if err := json.NewDecoder(io.LimitReader(rc, maxMeta)).Decode(v); err != nil {
		return fmt.Errorf("%w: invalid JSON from the upstream: %v", remote.ErrUpstream, err) //nolint:errorlint // upstream data
	}
	return nil
}

// packageBase returns the upstream's PackageBaseAddress (ending in "/") and the credentials to use there, from its
// cached service index. The address must be on the upstream's own host, or on a host remote.fileHosts lists (then
// without the upstream's credentials, and over https if the upstream is): a service index cannot point the server
// at an arbitrary, possibly internal, address.
func (h *handler) packageBase(ctx context.Context, rp *repo.Repository) (string, remote.Upstream, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return "", up, err
	}
	src := serviceIndexURL(rp)
	a, err := h.cached(ctx, rp, up, dirMeta+"/index.json", src, metadataTTL(rp), maxMeta,
		artifact.PutOptions{ContentType: "application/json"})
	if err != nil {
		return "", up, err
	}
	var doc struct {
		Resources []resource `json:"resources"`
	}
	if err := h.readJSON(ctx, a, &doc); err != nil {
		return "", up, err
	}
	i := slices.IndexFunc(doc.Resources, func(r resource) bool { return r.Type == "PackageBaseAddress/3.0.0" })
	if i < 0 {
		return "", up, fmt.Errorf("%w: the upstream's service index has no PackageBaseAddress/3.0.0", remote.ErrUpstream)
	}
	base, err := url.Parse(src)
	if err != nil {
		return "", up, err
	}
	u, err := url.Parse(doc.Resources[i].ID)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", up, fmt.Errorf("%w: invalid PackageBaseAddress", remote.ErrUpstream)
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	if u.Host != base.Host {
		if !slices.Contains(rp.Remote.FileHosts, u.Host) {
			return "", up, fmt.Errorf("%w: the upstream serves packages from %s, which remote.fileHosts does not list", remote.ErrUpstream, u.Host)
		}
		if u.Scheme != "https" && base.Scheme == "https" {
			return "", up, fmt.Errorf("%w: the upstream serves packages over plain http from another host", remote.ErrUpstream)
		}
		up.Username, up.Password = "", ""
	} else if base.Scheme == "https" {
		u.Scheme = "https"
	}
	return strings.TrimSuffix(u.String(), "/") + "/", up, nil
}

// remoteVersions returns a package's versions from the upstream's flat container, cached for the metadata TTL.
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository, id string) ([]version, bool, error) {
	base, up, err := h.packageBase(ctx, rp)
	if err != nil {
		return nil, false, err
	}
	a, err := h.cached(ctx, rp, up, id+"/"+dirMeta+"/index.json", base+id+"/index.json", metadataTTL(rp), maxMeta,
		artifact.PutOptions{ContentType: "application/json"})
	if isNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var doc struct {
		Versions []string `json:"versions"`
	}
	if err := h.readJSON(ctx, a, &doc); err != nil {
		return nil, false, err
	}
	var vs []version
	for _, v := range doc.Versions {
		if n, ok := normalizeVersion(v); ok {
			vs = append(vs, version{v: strings.ToLower(n)})
		}
	}
	return vs, true, nil
}

// remoteFile returns a version's package or manifest (stored at p) from the upstream's flat container, cached for
// good.
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, id, ver, p string) (*artifact.Artifact, error) {
	base, up, err := h.packageBase(ctx, rp)
	if err != nil {
		return nil, err
	}
	src := base + id + "/" + ver + "/" + p[strings.LastIndex(p, "/")+1:]
	limit, ct := int64(maxPackage), "application/octet-stream"
	if strings.HasSuffix(p, ".nuspec") {
		limit, ct = maxNuspec, "application/xml"
	}
	return h.cached(ctx, rp, up, p, src, permanent, limit,
		artifact.PutOptions{ContentType: ct, Package: &artifact.Package{PURL: purlOf(id, ver)}})
}
