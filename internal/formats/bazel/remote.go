// SPDX-License-Identifier: Apache-2.0

package bazel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"path"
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
	maxRegistryFile    = 16 << 20
	maxArchive         = 4 << 30
)

// defaultFileHosts are where well-known registries' source archives are, for remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{
	"bcr.bazel.build": {"github.com", "codeload.github.com", "objects.githubusercontent.com",
		"release-assets.githubusercontent.com"},
}

func fileHosts(rp *repo.Repository) []string {
	if len(rp.Remote.FileHosts) > 0 {
		return rp.Remote.FileHosts
	}
	return defaultFileHosts[hostOf(rp.Remote.URL)]
}

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(),
		RedirectHosts: fileHosts(rp)}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

// registryRoot is the upstream registry's URL (remote.url, such as https://bcr.bazel.build).
func registryRoot(rp *repo.Repository) string { return strings.TrimSuffix(rp.Remote.URL, "/") }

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

func hostOf(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Host
	}
	return ""
}

// cachedDoc returns an upstream document cached at p, fetched once across the cluster. A mutable document is kept
// for the metadata TTL and served from cache when the upstream is unreachable; an immutable one is kept for good.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p string, mutable bool, limit int64, build func(context.Context, remote.Upstream) ([]byte, error)) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	var cached []byte
	if a != nil {
		if cached, err = h.read(ctx, a, limit); err != nil {
			return nil, err
		}
	}
	fresh := func(a *artifact.Artifact) bool { return !mutable || time.Since(a.UpdatedAt) < metadataTTL(rp) }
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
		if int64(len(b)) > limit {
			return fmt.Errorf("%w: %s is larger than %d MiB", remote.ErrUpstream, p, limit>>20)
		}
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream", Overwrite: true})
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
	return h.read(ctx, a, limit)
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// registryMeta is a module's metadata.json: its versions, its yanked versions, and the fields it has besides,
// kept as the upstream gives them.
type registryMeta struct {
	Versions []string
	Yanked   map[string]string
	Other    map[string]json.RawMessage
}

func parseRegistryMeta(b []byte) (registryMeta, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil || doc == nil {
		return registryMeta{}, errors.New("not a metadata.json")
	}
	m := registryMeta{Yanked: map[string]string{}, Other: map[string]json.RawMessage{}}
	var versions []string
	if err := json.Unmarshal(doc["versions"], &versions); err != nil {
		return registryMeta{}, errors.New("metadata.json has no list of versions")
	}
	for _, v := range versions {
		if validVersion(v) && !slices.Contains(m.Versions, v) {
			m.Versions = append(m.Versions, v)
		}
	}
	if raw, ok := doc["yanked_versions"]; ok && string(raw) != "null" {
		var y map[string]string
		if err := json.Unmarshal(raw, &y); err != nil {
			return registryMeta{}, errors.New("metadata.json's yanked_versions is not an object of strings")
		}
		for v, why := range y {
			if validVersion(v) {
				m.Yanked[v] = why
			}
		}
	}
	for k, v := range doc {
		if k != "versions" && k != "yanked_versions" {
			m.Other[k] = v
		}
	}
	return m, nil
}

// remoteMeta returns an upstream module's metadata.json, cached for the metadata TTL.
func (h *handler) remoteMeta(ctx context.Context, rp *repo.Repository, name string) (registryMeta, error) {
	if !allowed(rp.Remote, name) {
		return registryMeta{}, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/remote/"+name+"/metadata.json", true, maxMetadata, func(ctx context.Context, up remote.Upstream) ([]byte, error) {
		b, _, err := h.svc.Fetcher.Fetch(ctx, up, registryRoot(rp)+"/modules/"+name+"/metadata.json", maxMetadata)
		if err != nil {
			return nil, err
		}
		if _, err := parseRegistryMeta(b); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, name, err) //nolint:errorlint // reported, not matched
		}
		return b, nil
	})
	if err != nil {
		return registryMeta{}, err
	}
	return parseRegistryMeta(b)
}

// remoteHas reports whether the upstream lists a version of a module.
func (h *handler) remoteHas(ctx context.Context, rp *repo.Repository, name, version string) (bool, error) {
	m, err := h.remoteMeta(ctx, rp, name)
	if isNotFound(err) {
		return false, nil
	}
	return err == nil && slices.Contains(m.Versions, version), err
}

// remoteFile returns a version's registry file from the upstream (MODULE.bazel, source.json), cached for good: a
// registry never changes a version's files.
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, name, version, file string) ([]byte, error) {
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	rel := "modules/" + name + "/" + version + "/" + file
	return h.cachedDoc(ctx, rp, dirMeta+"/remote/"+name+"/"+version+"/"+file, false, maxRegistryFile, func(ctx context.Context, up remote.Upstream) ([]byte, error) {
		b, _, err := h.svc.Fetcher.Fetch(ctx, up, registryRoot(rp)+"/"+rel, maxRegistryFile)
		if err != nil {
			return nil, err
		}
		if file == "source.json" {
			s, err := parseSource(b)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, rel, err) //nolint:errorlint // reported, not matched
			}
			if s.str("type") == "local_path" {
				// A path on the client's own machine: no registry the server proxies has a reason to name one.
				return nil, fmt.Errorf("%w: %s: a local_path source is not served from a remote", remote.ErrUpstream, rel)
			}
		}
		return b, nil
	})
}

// source is a source.json, its fields kept as given.
type source map[string]json.RawMessage

func parseSource(b []byte) (source, error) {
	var s source
	if err := json.Unmarshal(b, &s); err != nil || s == nil {
		return nil, errors.New("not a source.json")
	}
	return s, nil
}

func (s source) str(k string) string {
	var v string
	_ = json.Unmarshal(s[k], &v)
	return v
}

// isArchive reports whether a source.json names an archive (its type is "archive", or none).
func (s source) isArchive() bool { t := s.str("type"); return t == "" || t == "archive" }

// files returns the patches or overlay a source.json names: file to integrity.
func (s source) files(kind string) map[string]string {
	var m map[string]string
	_ = json.Unmarshal(s[kind], &m)
	return m
}

// archiveLink decides where a remote fetches a version's source archive from: the archive's URL, on the upstream's
// host or on one the remote allows (remote.fileHosts), over https (or plain http from a plain http upstream), and
// the file name it is served by. ok is false
// for an archive left where the upstream has it.
func archiveLink(rp *repo.Repository, s source) (link, file string, ok bool) {
	if !s.isArchive() {
		return "", "", false
	}
	u, err := url.Parse(s.str("url"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	base, err := url.Parse(registryRoot(rp))
	if err != nil {
		return "", "", false
	}
	switch {
	case u.Host == base.Host && (u.Scheme == "https" || (u.Scheme == "http" && base.Scheme == "http")):
	case (u.Scheme == "https" || (u.Scheme == "http" && base.Scheme == "http")) && slices.Contains(fileHosts(rp), u.Host):
	default:
		return "", "", false
	}
	file = path.Base(u.Path)
	if strings.HasSuffix(u.Path, "/") || !validFile(file) {
		return "", "", false
	}
	if _, err := checksum(s.str("integrity")); err != nil {
		return "", "", false
	}
	return u.String(), file, true
}

// checksum reads a Subresource Integrity value ("sha256-<base64>", sha384 or sha512) as a checksum to verify.
func checksum(sri string) (blob.Checksum, error) {
	alg, b64, _ := strings.Cut(sri, "-")
	sum, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return blob.Checksum{}, fmt.Errorf("integrity %q is not base64", sri)
	}
	var fn func() hash.Hash
	switch alg {
	case "sha256":
		fn = sha256.New
	case "sha384":
		fn = sha512.New384
	case "sha512":
		fn = sha512.New
	default:
		return blob.Checksum{}, fmt.Errorf("integrity %q is not sha256, sha384 or sha512", sri)
	}
	if len(sum) != fn().Size() {
		return blob.Checksum{}, fmt.Errorf("integrity %q has the wrong length", sri)
	}
	return blob.Checksum{Name: alg, New: fn, Sum: sum}, nil
}

// remoteSource returns a version's source.json from the upstream.
func (h *handler) remoteSource(ctx context.Context, rp *repo.Repository, name, version string) (source, error) {
	b, err := h.remoteFile(ctx, rp, name, version, "source.json")
	if err != nil {
		return nil, err
	}
	return parseSource(b)
}

// remoteExtra returns a patch or overlay file a version's source.json names, fetched once, checked against the
// integrity it gives, and kept.
func (h *handler) remoteExtra(ctx context.Context, rp *repo.Repository, name, version, kind, file string) (*artifact.Artifact, error) {
	s, err := h.remoteSource(ctx, rp, name, version)
	if err != nil {
		return nil, err
	}
	sri, ok := s.files(kind)[file]
	if !ok {
		return nil, fmt.Errorf("%w: source.json names no %s %s", artifact.ErrNotFound, kind, file)
	}
	sum, err := checksum(sri)
	if err != nil {
		return nil, fmt.Errorf("%w: %s@%s: %v", remote.ErrUpstream, name, version, err) //nolint:errorlint // reported
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	link := registryRoot(rp) + "/modules/" + name + "/" + version + "/" + kind + "/" + file
	p := dirMeta + "/remote/" + name + "/" + version + "/" + kind + "/" + file
	return h.fetchOnce(ctx, rp, p, up, link, blob.Expect{Size: -1, MaxSize: maxRegistryFile, Checksums: []blob.Checksum{sum}},
		artifact.PutOptions{ContentType: "text/plain"})
}

// remoteArchive returns a version's source archive, served as file: cached, or fetched once from where the
// upstream's source.json says, checked against its integrity, and kept.
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, name, version, file string) (*artifact.Artifact, error) {
	p := versionDir(name, version) + file
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	s, err := h.remoteSource(ctx, rp, name, version)
	if err != nil {
		return nil, err
	}
	link, f, ok := archiveLink(rp, s)
	if !ok || f != file {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	sum, _ := checksum(s.str("integrity"))
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	if hostOf(link) != hostOf(rp.Remote.URL) {
		up.Username, up.Password = "", "" // the upstream's credentials go to its own host only
	}
	a, err := h.fetchOnce(ctx, rp, p, up, link, blob.Expect{Size: -1, MaxSize: maxArchive, Checksums: []blob.Checksum{sum}},
		artifact.PutOptions{ContentType: "application/octet-stream", Package: &artifact.Package{PURL: purl(name, version)}})
	if err == nil && h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return a, err
}

// fetchOnce fetches link into rp at p once across the cluster, and keeps it.
func (h *handler) fetchOnce(ctx context.Context, rp *repo.Repository, p string, up remote.Upstream, link string, exp blob.Expect, opts artifact.PutOptions) (*artifact.Artifact, error) {
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}
