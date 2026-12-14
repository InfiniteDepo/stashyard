// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long a cached version list, @latest or checksum database lookup is served before it
// is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// permanent marks cached documents that never change upstream (a version's files, checksum database tiles).
const permanent time.Duration = -1

const (
	maxMeta  = 4 << 20 // a version list, .info, .mod or checksum database response
	maxQuery = 1 << 20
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

// allowed applies the remote's include and exclude patterns to the module's folder (its encoded path).
func allowed(cfg *repo.RemoteConfig, m mod) bool {
	p := m.folder()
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
func (h *handler) cached(ctx context.Context, rp *repo.Repository, p, src string, ttl time.Duration, maxSize int64,
	opts artifact.PutOptions, check func([]byte) error) (*artifact.Artifact, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	return h.cachedFrom(ctx, rp, up, p, src, ttl, maxSize, opts, check)
}

// cachedFrom is cached with the given upstream credentials. If check is set, the document must pass it to be
// cached: an upstream answering with something else (an error page sent as 200) fails with a 502.
func (h *handler) cachedFrom(ctx context.Context, rp *repo.Repository, up remote.Upstream, p, src string, ttl time.Duration,
	maxSize int64, opts artifact.PutOptions, check func([]byte) error) (*artifact.Artifact, error) {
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
		if check != nil {
			if err := checkUpload(ctx, u, check); err != nil {
				u.Discard(ctx)
				return fmt.Errorf("%w: %s: %w", remote.ErrUpstream, p, err)
			}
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

func (h *handler) remoteList(ctx context.Context, rp *repo.Repository, m mod) ([]byte, error) {
	a, err := h.cached(ctx, rp, m.esc+"/@v/list", upstreamURL(rp, m.esc+"/@v/list"), metadataTTL(rp), maxMeta,
		artifact.PutOptions{ContentType: "text/plain; charset=utf-8"}, nil)
	if err != nil {
		return nil, err
	}
	return h.read(ctx, a, maxMeta)
}

func (h *handler) remoteLatest(ctx context.Context, rp *repo.Repository, m mod) ([]byte, error) {
	a, err := h.cached(ctx, rp, m.esc+"/@latest", upstreamURL(rp, m.esc+"/@latest"), metadataTTL(rp), maxMeta,
		artifact.PutOptions{ContentType: contentTypes[".info"]}, nil)
	if err != nil {
		return nil, err
	}
	return h.read(ctx, a, maxMeta)
}

// remoteFile returns a version's file from the upstream, cached for good. The go command checks .mod and .zip
// against the checksum database (through sumdb/, or directly), which also covers what this cache serves; but a
// file cached for good must not be an upstream error page either, which would break the version for every client,
// so .info and .mod are parsed before they are kept (the fetcher's error-page check covers .zip).
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, m mod, version, ext string) (*artifact.Artifact, error) {
	limit := int64(maxMeta)
	var check func([]byte) error
	switch ext {
	case ".zip":
		limit = maxZip
	case ".info":
		check = func(b []byte) error {
			var i info
			if json.Unmarshal(b, &i) != nil || i.Version != version {
				return errors.New("not a .info for the version")
			}
			return nil
		}
	case ".mod":
		check = func(b []byte) error {
			if f, err := modfile.ParseLax("go.mod", b, nil); err != nil || f.Module == nil {
				return errors.New("not a go.mod")
			}
			return nil
		}
	}
	p := m.file(version, ext)
	return h.cached(ctx, rp, p, upstreamURL(rp, p), permanent, limit,
		artifact.PutOptions{ContentType: contentTypes[ext], Package: &artifact.Package{PURL: m.purl(version)}}, check)
}

// checkUpload reads a small downloaded document and runs check on it.
func checkUpload(ctx context.Context, u *blob.Upload, check func([]byte) error) error {
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxMeta+1))
	if err != nil {
		return err
	}
	return check(b)
}

// remoteQuery resolves a version query (a branch, a commit) through the upstream, uncached: its answer changes.
func (h *handler) remoteQuery(ctx context.Context, rp *repo.Repository, m mod, q string) ([]byte, error) {
	eq, err := module.EscapeVersion(q)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid version query", artifact.ErrNotFound)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	b, _, err := h.svc.Fetcher.Fetch(ctx, up, upstreamURL(rp, m.esc+"/@v/"+eq+".info"), maxQuery)
	if err != nil {
		return nil, err
	}
	var i info
	if err := json.Unmarshal(b, &i); err != nil || !canonical(i.Version) {
		return nil, fmt.Errorf("%w: the upstream answered %s@%s with an invalid .info", remote.ErrUpstream, m.path, q)
	}
	return b, nil
}

var (
	sumdbNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9](:[0-9]+)?$`)
	// sumdbPathRE accepts the checksum database's endpoints: supported, latest, lookup/<module>@<version> and
	// tile/<height>/<level or data>/<index>[.p/<width>].
	sumdbPathRE = regexp.MustCompile(`^(supported|latest|lookup/[A-Za-z0-9._~!/+-]+@[A-Za-z0-9._~!+-]+|tile/[0-9]+/(data|[0-9]+)/(x[0-9]{3}/)*[0-9]{3}(\.p/[0-9]+)?)$`)
)

// defaultSumdb is the checksum database every remote proxies; others need listing in remote.fileHosts.
const defaultSumdb = "sum.golang.org"

// sumdb proxies a checksum database through a remote member, so clients that reach only this server can verify
// modules. A database's name is its host (sum.golang.org is https://sum.golang.org/), which is contacted directly,
// without the upstream's credentials: module proxies such as proxy.golang.org do not proxy it. Tiles, which
// never change, are cached for good, other responses for the metadata TTL; lookups and /latest carry the remote's
// tree head (sumdb.go).
func (h *handler) sumdb(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, p string) {
	// Any read grant in rp, path-limited or not, suffices (path "" asks for read somewhere); anonymous callers
	// need anonymous read.
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if !sumdbNameRE.MatchString(name) || len(name) > 253 || !sumdbPathRE.MatchString(p) || strings.Contains(p, "..") {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	a, body, err := h.sumdbFrom(r, rp, name, p, 0)
	if err != nil {
		h.fail(w, err)
		return
	}
	switch {
	case body != nil: // a lookup or the latest tree, with the remote's tree head
		writeBody(w, r, "text/plain; charset=utf-8", body)
	case a == nil: // supported
		w.WriteHeader(http.StatusOK)
	default:
		a.ContentType = "application/octet-stream"
		format.StreamArtifact(w, r, h.svc, a)
	}
}

// sumdbFrom returns the database's tile at p, or the bytes of its other responses (nil for supported).
func (h *handler) sumdbFrom(r *http.Request, rp *repo.Repository, name, p string, depth int) (*artifact.Artifact, []byte, error) {
	switch rp.Kind {
	case repo.Remote:
		if name != defaultSumdb && !slices.Contains(rp.Remote.FileHosts, name) {
			break
		}
		if p == "supported" {
			return nil, nil, nil // answered without asking: this remote proxies the database
		}
		// sum.golang.org over https; a database in remote.fileHosts with the scheme of the remote's own URL.
		scheme := "https"
		if u, err := url.Parse(rp.Remote.URL); err == nil && name != defaultSumdb {
			scheme = u.Scheme
		}
		up := remote.Upstream{Label: rp.Name, Timeout: rp.Remote.Timeout.Std(), RateLimitWait: rp.Remote.RateLimitWait.Std(), RedirectHosts: rp.Remote.FileHosts}
		d := newSumdbRemote(h, rp, up, name, scheme)
		switch {
		case p == "latest":
			b, err := d.latest(r.Context())
			return nil, b, err
		case strings.HasPrefix(p, "lookup/"):
			b, err := d.lookup(r.Context(), p)
			return nil, b, err
		}
		a, err := d.cached(r.Context(), p)
		return a, nil, err
	case repo.Virtual:
		// Every member, whatever the caller may read in it: checksum database responses are public, and reveal
		// nothing of the members' contents. Reading somewhere in rp (checked in sumdb) suffices.
		if depth >= maxVirtualDepth {
			return nil, nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		var firstErr error
		for _, mr := range h.allMembers(r.Context(), rp) {
			a, b, err := h.sumdbFrom(r, mr, name, p, depth+1)
			if err == nil {
				return a, b, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, nil, firstErr
		}
	}
	return nil, nil, fmt.Errorf("%w: checksum database %s is not proxied here", artifact.ErrNotFound, name)
}
