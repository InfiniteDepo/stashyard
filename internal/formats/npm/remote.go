// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long a cached upstream packument is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// upstreamDoc is the part of an upstream packument the cache reads.
type upstreamDoc struct {
	Name     string                     `json:"name"`
	DistTags map[string]string          `json:"dist-tags"`
	Versions map[string]json.RawMessage `json:"versions"`
	Time     map[string]string          `json:"time"`
}

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: cfg.FileHosts,
		Header: http.Header{"Accept": {"application/json"}}}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

func allowed(cfg *repo.RemoteConfig, name string) bool {
	p := name + "/-"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

// cachedPackument returns the stored upstream packument of name, if any: parsed once per node and content (see
// docCache). The document is shared and must not be modified.
func (h *handler) cachedPackument(ctx context.Context, rp *repo.Repository, name string) (*artifact.Artifact, *upstreamDoc, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, name+"/"+dirMeta+"/"+filePackument)
	if err != nil {
		return nil, nil, err
	}
	doc, err := h.docs.get(a.Digest, a.Size, func() (*upstreamDoc, error) {
		b, err := h.readAll(ctx, a, maxPackument)
		if err != nil {
			return nil, err
		}
		return parseUpstreamDoc(b)
	})
	if err != nil {
		return nil, nil, err
	}
	return a, doc, nil
}

// remoteDoc returns the upstream packument of name: cached, or fetched once across the cluster when missing or
// older than the metadata TTL. A stale copy is served when the upstream is unreachable.
func (h *handler) remoteDoc(ctx context.Context, rp *repo.Repository, name string) (*upstreamDoc, error) {
	ttl := rp.Remote.MetadataTTL.Std()
	if ttl <= 0 {
		ttl = defaultMetadataTTL
	}
	cachedA, cached, err := h.cachedPackument(ctx, rp, name)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	fresh := func(a *artifact.Artifact) bool { return a != nil && time.Since(a.UpdatedAt) < ttl }
	if fresh(cachedA) || rp.Remote.Offline || !allowed(rp.Remote, name) {
		if cached != nil {
			return cached, nil
		}
		return nil, fmt.Errorf("%w: package %s", artifact.ErrNotFound, name)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	p := name + "/" + dirMeta + "/" + filePackument
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		body, _, err := h.svc.Fetcher.Fetch(ctx, up, strings.TrimSuffix(rp.Remote.URL, "/")+"/"+escapedName(name), maxPackument)
		if err != nil {
			return err
		}
		doc, err := parseUpstreamDoc(body)
		if err != nil || doc.Name != name {
			return fmt.Errorf("%w: upstream sent an unreadable packument for %s", remote.ErrUpstream, name)
		}
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(body), blob.Expect{Size: int64(len(body))})
		if err != nil {
			return err
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
		if err == nil {
			h.svc.Log.Info("cached packument from upstream", "repo", rp.Name, "package", name, "versions", len(doc.Versions))
		}
		return err
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, cached != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if cached != nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached packument", "repo", rp.Name, "package", name, "err", err)
			return cached, nil
		}
		return nil, err
	}
	_, doc, err := h.cachedPackument(ctx, rp, name)
	return doc, err
}

// remotePackument returns a remote package's packument.
func (h *handler) remotePackument(ctx context.Context, rp *repo.Repository, name string) (*packument, error) {
	doc, err := h.remoteDoc(ctx, rp, name)
	if err != nil {
		return nil, err
	}
	return packumentOf(name, doc), nil
}

// parseUpstreamDoc reads an upstream packument.
func parseUpstreamDoc(b []byte) (*upstreamDoc, error) {
	var doc upstreamDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// packumentOf is the packument a remote serves for an upstream packument (doc is shared and not modified).
func packumentOf(name string, doc *upstreamDoc) *packument {
	pk := newPackument(name)
	for v, d := range doc.Versions {
		pk.Versions[v] = d
	}
	for t, v := range doc.DistTags {
		pk.DistTags[t] = v
	}
	for k, v := range doc.Time {
		pk.Times[k] = v
	}
	pk.fixTags()
	return pk
}

// versionOfFile finds the version whose tarball is file (name-1.2.3.tgz) among a packument's versions.
func versionOfFile(name, file string, versions map[string]json.RawMessage) (string, bool) {
	v, ok := strings.CutPrefix(file, baseName(name)+"-")
	if !ok {
		return "", false
	}
	v, ok = strings.CutSuffix(v, ".tgz")
	if !ok {
		return "", false
	}
	_, ok = versions[v]
	return v, ok
}

// getTarball serves a tarball through the vulnerability gate, fetching it from the upstream for remote
// repositories.
func (h *handler) getTarball(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, file string) {
	if err := h.authorize(r, rp, name, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.findTarball(r, rp, name, file, 0)
	if err != nil {
		h.fail(w, err)
		return
	}
	format.ServeArtifact(w, r, h.svc, rp, a)
}

func (h *handler) findTarball(r *http.Request, rp *repo.Repository, name, file string, depth int) (*artifact.Artifact, error) {
	return h.tarballIn(r, rp, name, file, depth, false)
}

// tarballIn is findTarball; localOnly leaves out remote repositories (see virtualMembers).
func (h *handler) tarballIn(r *http.Request, rp *repo.Repository, name, file string, depth int, localOnly bool) (*artifact.Artifact, error) {
	p := name + "/-/" + file
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(r.Context(), rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: package %s is hosted locally", artifact.ErrNotFound, name)
		}
		return h.remoteTarball(r.Context(), rp, name, file)
	case repo.Virtual:
		members, localOnly, err := h.virtualMembers(r, rp, name, depth, localOnly)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, member := range members {
			a, err := h.tarballIn(r, member, name, file, depth+1, localOnly)
			if err == nil {
				return a, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// remoteTarball returns a cached tarball, fetching it once across the cluster from the URL the upstream packument
// gives, verified against the version's integrity and shasum.
func (h *handler) remoteTarball(ctx context.Context, rp *repo.Repository, name, file string) (*artifact.Artifact, error) {
	p := name + "/-/" + file
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil || !errors.Is(err, artifact.ErrNotFound) {
		return a, err
	}
	if rp.Remote.Offline || !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	doc, err := h.remoteDoc(ctx, rp, name)
	if err != nil {
		return nil, err
	}
	version, ok := versionOfFile(name, file, doc.Versions)
	if !ok {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	var vd struct {
		versionDoc
		Dist struct {
			Tarball   string `json:"tarball"`
			Shasum    string `json:"shasum"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	}
	if err := json.Unmarshal(doc.Versions[version], &vd); err != nil || vd.Dist.Tarball == "" {
		return nil, fmt.Errorf("%w: upstream lists no tarball for %s@%s", remote.ErrUpstream, name, version)
	}
	src, err := tarballURL(rp.Remote.URL, vd.Dist.Tarball)
	if err != nil {
		return nil, err
	}
	checks := blobChecksums(vd.Dist.Shasum, vd.Dist.Integrity)
	if len(checks) == 0 {
		// Every registry publishes dist.shasum: without a usable checksum the tarball, kept for good, could be an
		// upstream error page.
		return nil, fmt.Errorf("%w: upstream lists no usable shasum or integrity for %s@%s", remote.ErrUpstream, name, version)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	up.Header = nil
	var published *time.Time
	if t, err := time.Parse(time.RFC3339Nano, doc.Time[version]); err == nil {
		published = &t
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, _, err := h.svc.Fetcher.Download(ctx, up, src, blob.Expect{Size: -1, Checksums: checks})
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			// The upstream's fault, not the client's.
			return fmt.Errorf("%w: %s@%s: %v", remote.ErrUpstream, name, version, err) //nolint:errorlint // a 502, not a 400
		}
		if err != nil {
			return err
		}
		meta, err := withTarball(doc.Versions[version], "")
		if err != nil {
			u.Discard(ctx)
			return err
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{
			ContentType: "application/octet-stream", Overwrite: true, Metadata: meta,
			Package: &artifact.Package{PURL: purlOf(name, version), Licenses: licensesOf(vd.License), PublishedAt: published},
		})
		if err == nil {
			h.svc.Log.Info("cached tarball from upstream", "repo", rp.Name, "package", name, "version", version, "digest", u.Digest)
		}
		return err
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// tarballURL resolves a packument's tarball URL against the upstream. Tarballs must come from the upstream's own
// host, so a packument cannot make the server fetch from elsewhere.
func tarballURL(base, tarball string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	t, err := b.Parse(tarball)
	if err != nil {
		return "", fmt.Errorf("%w: invalid tarball URL", remote.ErrUpstream)
	}
	if t.Host != b.Host {
		// Registries such as npmjs list tarballs on their own host; mirrors may list the original registry's.
		// Fetch the same path from the configured upstream instead.
		if prefix := strings.TrimSuffix(b.Path, "/"); prefix != "" && !strings.HasPrefix(t.Path, prefix+"/") {
			t.Path = prefix + t.Path
		}
	}
	// Always the upstream's scheme and credentials: never send them over http to an https upstream's host.
	t.Scheme, t.Host, t.User = b.Scheme, b.Host, b.User
	return t.String(), nil
}

// protectMetadata keeps a package's registry metadata whatever the cleanup rules say: it is not a version.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if path.Base(path.Dir(it.Path)) == dirMeta {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
