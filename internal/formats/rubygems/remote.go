// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long a cached upstream index document is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

const (
	// maxIndex caps an upstream's versions file and legacy indexes (rubygems.org's versions file is tens of MiB).
	maxIndex = 512 << 20
	// maxInfo caps a gem's compact index entry and quick specification.
	maxInfo = 16 << 20
)

// permanent marks cached documents that never change upstream (a version's quick specification).
const permanent time.Duration = -1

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

func allowed(cfg *repo.RemoteConfig, gem string) bool {
	p := gem + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func upstreamURL(rp *repo.Repository, p string) string {
	return strings.TrimSuffix(rp.Remote.URL, "/") + "/" + p
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

// cached returns the upstream document src stored at p: cached, or fetched once across the cluster when missing
// or older than ttl. A stale copy is served when the upstream is unreachable.
func (h *handler) cached(ctx context.Context, rp *repo.Repository, p, src string, ttl time.Duration, maxSize int64) (*artifact.Artifact, error) {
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
		u, _, err := h.svc.Fetcher.Download(ctx, up, src, blob.Expect{Size: -1, MaxSize: maxSize})
		if err != nil {
			return err
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream",
			Overwrite: true}); err != nil {
			return err
		}
		h.svc.Log.Info("cached index document from upstream", "repo", rp.Name, "path", p, "size", u.Size)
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

// read returns a stored artifact's content, at most maxSize bytes.
func (h *handler) read(ctx context.Context, a *artifact.Artifact, maxSize int64) ([]byte, error) {
	if a.Size > maxSize {
		return nil, fmt.Errorf("%s is too large", a.Path)
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// remoteInfo returns a gem's compact index entry from the upstream, as the upstream wrote it: its MD5 must match
// the upstream's versions file, which listings pass on.
func (h *handler) remoteInfo(ctx context.Context, rp *repo.Repository, gem string) ([]byte, error) {
	if !allowed(rp.Remote, gem) {
		return nil, fmt.Errorf("%w: gem %s", artifact.ErrNotFound, gem)
	}
	a, err := h.cached(ctx, rp, gem+"/"+dirMeta+"/info", upstreamURL(rp, "info/"+gem), metadataTTL(rp), maxInfo)
	if err != nil {
		return nil, err
	}
	return h.read(ctx, a, maxInfo)
}

// remoteVersions returns the upstream's cached versions file.
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository) (*artifact.Artifact, error) {
	return h.cached(ctx, rp, dirMeta+"/versions", upstreamURL(rp, "versions"), metadataTTL(rp), maxIndex)
}

// parseInfo reads a compact index entry: one line per version, "<key> <dependencies>|<requirements>", where the
// requirements include checksum:<sha256>. It maps each key to its sha256 (empty if the line has none, or one that
// is not 64 hex digits).
func parseInfo(b []byte) map[string]string {
	out := map[string]string{}
	for line := range strings.SplitSeq(string(b), "\n") {
		k, rest, ok := strings.Cut(line, " ")
		if !ok || k == "---" {
			continue
		}
		_, reqs, _ := strings.Cut(rest, "|")
		sha := ""
		for req := range strings.SplitSeq(reqs, ",") {
			if v, ok := strings.CutPrefix(req, "checksum:"); ok && len(v) == 64 {
				if _, err := hex.DecodeString(v); err == nil {
					sha = strings.ToLower(v)
				}
			}
		}
		out[k] = sha
	}
	return out
}

// remoteListed returns the sha256 the upstream lists for a version, and whether it lists it at all.
func (h *handler) remoteListed(ctx context.Context, rp *repo.Repository, c candidate) (string, bool, error) {
	body, err := h.remoteInfo(ctx, rp, c.name)
	if err != nil {
		return "", false, err
	}
	sha, ok := parseInfo(body)[c.key]
	return sha, ok, nil
}

// remoteGem returns a remote's gem file: cached, or fetched once across the cluster, checked against the sha256
// the upstream's compact index lists and against its own specification.
func (h *handler) remoteGem(ctx context.Context, rp *repo.Repository, c candidate) (*artifact.Artifact, error) {
	full := c.name + "-" + c.key
	p := c.name + "/" + full + ".gem"
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err == nil || !errors.Is(err, artifact.ErrNotFound) {
		return a, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	sha, ok, err := h.remoteListed(ctx, rp, c)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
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
		exp := blob.Expect{Size: -1}
		if sha != "" {
			exp.Digest = "sha256:" + sha
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, upstreamURL(rp, "gems/"+full+".gem"), exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // a 502, not a 400
		}
		if err != nil {
			return err
		}
		spec, err := h.uploadedSpec(ctx, u)
		if err == nil && (spec.Name != c.name || spec.fullName() != full) {
			err = fmt.Errorf("it holds %s", spec.fullName())
		}
		if err != nil {
			u.Discard(ctx)
			return fmt.Errorf("%w: %s is not a valid gem: %v", remote.ErrUpstream, p, err) //nolint:errorlint // a 502
		}
		meta, err := json.Marshal(spec)
		if err != nil {
			u.Discard(ctx)
			return err
		}
		opts := artifact.PutOptions{ContentType: "application/octet-stream", Overwrite: true, Metadata: meta,
			Package: &artifact.Package{PURL: purlOf(spec.Name, spec.Version, spec.Platform), Licenses: spec.Licenses}}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		if h.svc.Gate != nil {
			h.svc.Gate.Changed()
		}
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// uploadedSpec reads the specification of an ingested gem.
func (h *handler) uploadedSpec(ctx context.Context, u *blob.Upload) (*gemSpec, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return readGem(rc)
}

// remoteQuick returns a remote's quick specification of a version the upstream lists, cached for good.
func (h *handler) remoteQuick(ctx context.Context, rp *repo.Repository, c candidate) (*artifact.Artifact, error) {
	full := c.name + "-" + c.key
	p := c.name + "/" + dirMeta + "/" + full + ".gemspec.rz"
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil || !errors.Is(err, artifact.ErrNotFound) {
		return a, err
	}
	if _, ok, err := h.remoteListed(ctx, rp, c); err != nil || !ok {
		if err == nil {
			err = fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return nil, err
	}
	return h.cached(ctx, rp, p, upstreamURL(rp, "quick/Marshal.4.8/"+full+".gemspec.rz"), permanent, maxInfo)
}
