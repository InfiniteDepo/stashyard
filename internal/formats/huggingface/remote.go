// SPDX-License-Identifier: Apache-2.0

package huggingface

import (
	"context"
	"crypto/sha1" //nolint:gosec // git names blobs by SHA-1
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	defaultMetadataTTL = 10 * time.Minute
	maxMetadata        = 64 << 20
	maxFile            = 1 << 40
	permanent          = time.Duration(-1)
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

func allowed(cfg *repo.RemoteConfig, x hfRepo) bool {
	p := x.prefix()
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func readUpload(ctx context.Context, u *blob.Upload, limit int64) ([]byte, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// escapePath escapes each segment of a path for a URL.
func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// cachedDoc returns an upstream document cached at p: kept for ttl (or for good), fetched once across the cluster
// when missing or older, served from cache when the upstream is unreachable. A document check refuses never
// replaces the cached one, and a cached copy that fails the check counts as missing.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link string, ttl time.Duration, check func([]byte) error) ([]byte, error) {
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
	fresh := func(a *artifact.Artifact) bool { return ttl == permanent || time.Since(a.UpdatedAt) < ttl }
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
		b, err := readUpload(ctx, u, maxMetadata)
		if err != nil {
			return err
		}
		if err := check(b); err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
		return err
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, a != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if a == nil || errors.Is(err, remote.ErrNotFound) || errors.Is(err, remote.ErrAuth) {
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

// upstreamInfo is what the Hub says of a repository at a revision (with blobs=true).
type upstreamInfo struct {
	ID           string `json:"id"`
	SHA          string `json:"sha"`
	LastModified string `json:"lastModified"`
	Siblings     []struct {
		RFilename string `json:"rfilename"`
		Size      int64  `json:"size"`
		BlobID    string `json:"blobId"`
		LFS       *struct {
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		} `json:"lfs"`
	} `json:"siblings"`
}

func parseInfo(b []byte) (*upstreamInfo, error) {
	var d upstreamInfo
	if json.Unmarshal(b, &d) != nil || !commitRE.MatchString(d.SHA) || d.Siblings == nil {
		return nil, errors.New("not a repository's information")
	}
	return &d, nil
}

// remoteSnapshot returns an upstream repository at a revision, from its information (with files' sizes, blob IDs
// and SHA-256s): cached for the metadata TTL, or for good at a commit ID. Files whose paths the server cannot
// serve are left out.
func (h *handler) remoteSnapshot(ctx context.Context, rp *repo.Repository, x hfRepo, rev string) (*snapshot, error) {
	if !allowed(rp.Remote, x) {
		return nil, repoNotFound(x)
	}
	if rev == "" || strings.ContainsAny(rev, "\x00\\") || len(rev) > 256 {
		return nil, revisionNotFound(x, rev)
	}
	ttl := metadataTTL(rp)
	if commitRE.MatchString(rev) {
		ttl = permanent
	}
	link := strings.TrimSuffix(rp.Remote.URL, "/") + "/api/" + x.kind + "/" + x.id + "/revision/" + url.PathEscape(rev) + "?blobs=true"
	b, err := h.cachedDoc(ctx, rp, x.meta()+"revisions/"+url.PathEscape(rev)+".json", link, ttl, func(b []byte) error {
		d, err := parseInfo(b)
		// The Hub redirects a renamed repository to its new name: that is another repository, which
		// remote.include, remote.exclude and local members' precedence were not checked against.
		if err == nil && d.ID != "" && !strings.EqualFold(d.ID, x.id) {
			return fmt.Errorf("the upstream answered for %s, not %s (renamed?)", d.ID, x.id)
		}
		return err
	})
	switch {
	case errors.Is(err, remote.ErrNotFound) && rev == mainBranch:
		return nil, repoNotFound(x)
	case errors.Is(err, remote.ErrNotFound):
		return nil, &hubError{"RevisionNotFound", fmt.Errorf("%w: %s at %s not found upstream", artifact.ErrNotFound, x.id, rev)}
	case errors.Is(err, remote.ErrAuth) && rp.Remote.SealedPassword() == "":
		// Without a token, the Hub answers 401 for a repository that does not exist (and for a private one);
		// a gated repository's information is public.
		return nil, repoNotFound(x)
	case errors.Is(err, remote.ErrAuth):
		return nil, gated(x)
	case err != nil:
		return nil, err
	}
	d, err := parseInfo(b)
	if err != nil {
		return nil, err
	}
	s := &snapshot{Commit: d.SHA, info: b, rp: rp, Files: make([]fileEntry, 0, len(d.Siblings))}
	s.Date, _ = time.Parse(time.RFC3339, d.LastModified)
	for _, sib := range d.Siblings {
		if !validFile(sib.RFilename) {
			continue
		}
		f := fileEntry{Path: sib.RFilename, Size: sib.Size, BlobID: strings.ToLower(sib.BlobID)}
		if sib.LFS != nil && oidRE.MatchString(strings.ToLower(sib.LFS.SHA256)) {
			f.LFS, f.Size = strings.ToLower(sib.LFS.SHA256), sib.LFS.Size
		}
		s.Files = append(s.Files, f)
	}
	return s, nil
}

// remoteFile returns a file of an upstream repository at a commit: cached, or fetched once and kept (a commit
// never changes). A large file is checked against its SHA-256, another against its git blob ID.
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, x hfRepo, commit string, f fileEntry) (*artifact.Artifact, error) {
	p := x.filePath(commit, f.Path)
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, entryNotFound(x, f.Path)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	link := strings.TrimSuffix(rp.Remote.URL, "/") + "/" + x.urlPrefix() + "/resolve/" + commit + "/" + escapePath(f.Path)
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		exp := blob.Expect{Size: -1, MaxSize: maxFile}
		if f.LFS != "" {
			exp.Digest, exp.Size = "sha256:"+f.LFS, f.Size
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if f.LFS == "" && !commitRE.MatchString(f.BlobID) {
			// Neither checksum: a file kept for good could be an upstream error page.
			return fmt.Errorf("%w: %s: the upstream gives neither an LFS SHA-256 nor a git blob ID", remote.ErrUpstream, p)
		}
		if f.LFS == "" {
			got, err := blobIDOf(ctx, u)
			if err != nil {
				return err
			}
			if got != f.BlobID {
				return fmt.Errorf("%w: %s: git blob ID %s, the upstream gives %s", remote.ErrUpstream, p, got, f.BlobID)
			}
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream",
			Package: &artifact.Package{PURL: purlOf(x, commit)}}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		if errors.Is(err, remote.ErrAuth) {
			return nil, gated(x) // a gated repository's files need a token with access
		}
		return nil, err
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// gated is the Hub's answer for a repository the upstream will not let the remote read.
func gated(x hfRepo) error {
	return &hubError{"GatedRepo", fmt.Errorf("%w: the upstream refuses %s (gated or private: the remote needs a token that may read it)",
		auth.ErrForbidden, x.id)}
}

// blobIDOf computes an upload's git blob ID.
func blobIDOf(ctx context.Context, u *blob.Upload) (string, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	h := sha1.New() //nolint:gosec // git names blobs by SHA-1
	_, _ = fmt.Fprintf(h, "blob %d\x00", u.Size)
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
