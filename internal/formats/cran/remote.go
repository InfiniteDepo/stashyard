// SPDX-License-Identifier: Apache-2.0

package cran

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // R's indexes give MD5 sums
	"crypto/sha256"
	"encoding/hex"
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

const (
	defaultMetadataTTL = 10 * time.Minute
	maxMetadata        = 64 << 20  // a compressed index
	maxIndex           = 512 << 20 // an index, uncompressed
	maxPackage         = 2 << 30
)

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Username: cfg.Username, Timeout: cfg.Timeout.Std(), RedirectHosts: cfg.FileHosts}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.Box().Open(sealed); err != nil {
			return up, fmt.Errorf("decrypt upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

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

func upstreamURL(rp *repo.Repository, p string) string {
	return strings.TrimSuffix(rp.Remote.URL, "/") + "/" + p
}

// cachedDoc returns an upstream document cached at p: cached for the metadata TTL, fetched once across the cluster
// when missing or older, and served from cache when the upstream is unreachable. A document check refuses never
// replaces the cached one, and a cached copy that fails the check counts as missing.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link string, check func([]byte) error) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	var cached []byte
	if a != nil {
		if cached, err = h.read(ctx, a, maxMetadata); err != nil {
			return nil, err
		}
		if check(cached) != nil {
			a, cached = nil, nil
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
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxMetadata})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		b, err := h.readUpload(ctx, u)
		if err != nil {
			return err
		}
		if err := check(b); err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/gzip", Overwrite: true})
		return err
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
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

func (h *handler) readUpload(ctx context.Context, u *blob.Upload) ([]byte, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, maxMetadata))
}

// parseIndex reads a gzipped index.
func parseIndex(gz []byte) ([]record, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, errors.New("not a gzipped index")
	}
	b, err := io.ReadAll(io.LimitReader(zr, maxIndex+1))
	if err != nil {
		return nil, fmt.Errorf("not a gzipped index: %w", err)
	}
	if len(b) > maxIndex {
		return nil, errors.New("the index is too large")
	}
	recs, err := parseDCF(b)
	if err != nil {
		return nil, fmt.Errorf("not an index: %w", err)
	}
	for _, rec := range recs {
		if rec.get("Package") == "" || rec.get("Version") == "" {
			return nil, errors.New("not an index: an entry without Package or Version")
		}
	}
	return recs, nil
}

// remoteIndex returns an upstream's index of a directory, with only the entries the server can serve: valid names
// and versions, in the directory itself (no Path), allowed by remote.include and remote.exclude.
func (h *handler) remoteIndex(ctx context.Context, rp *repo.Repository, dir string) ([]record, error) {
	p := dirMeta + "/" + dir + "/PACKAGES.gz"
	gz, err := h.cachedDoc(ctx, rp, p, upstreamURL(rp, dir+"/PACKAGES.gz"), func(b []byte) error {
		_, err := parseIndex(b)
		return err
	})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(gz)
	key := rp.Name + "\x00" + dir + "\x00" + hex.EncodeToString(sum[:])
	if recs, ok := h.parsed.get(key); ok {
		return recs, nil
	}
	all, err := parseIndex(gz)
	if err != nil {
		return nil, err
	}
	recs := make([]record, 0, len(all))
	for _, rec := range all {
		name := rec.get("Package")
		if nameRE.MatchString(name) && versionRE.MatchString(rec.get("Version")) && rec.get("Path") == "" && allowed(rp.Remote, name) {
			recs = append(recs, rec)
		}
	}
	h.parsed.put(key, recs)
	return recs, nil
}

// remoteFile returns a remote's package file: cached, or fetched from the upstream and kept (a version never
// changes). A source package the upstream no longer has in src/contrib is fetched from src/contrib/Archive, as
// CRAN moves older versions there. The MD5 the upstream's index gives for the version, if any, is checked.
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, f pkgFile) (*artifact.Artifact, error) {
	p := f.path()
	if !allowed(rp.Remote, f.name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, f.name)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	want := ""
	if recs, err := h.remoteIndex(ctx, rp, f.dir); err == nil {
		for _, rec := range recs {
			if rec.get("Package") == f.name && rec.get("Version") == f.version {
				want = strings.ToLower(rec.get("MD5sum"))
			}
		}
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
		exp := blob.Expect{Size: -1, MaxSize: maxPackage}
		u, _, err := h.svc.Fetcher.Download(ctx, up, upstreamURL(rp, p), exp)
		if errors.Is(err, remote.ErrNotFound) && f.dir == srcDir {
			u, _, err = h.svc.Fetcher.Download(ctx, up, upstreamURL(rp, srcDir+"/Archive/"+f.name+"/"+f.file()), exp)
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if want != "" {
			got, err := md5Of(ctx, u)
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("%w: %s: MD5 %s, the index gives %s", remote.ErrUpstream, p, got, want)
			}
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: contentType(f),
			Package: &artifact.Package{PURL: purlOf(f.name, f.version)}}); err != nil {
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

func md5Of(ctx context.Context, u *blob.Upload) (string, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	sum := md5.New() //nolint:gosec // R's indexes give MD5 sums
	if _, err := io.Copy(sum, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
