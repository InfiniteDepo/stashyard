// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long cached maven-metadata.xml and non-unique snapshot files are served before they are
// fetched again.
const defaultMetadataTTL = 10 * time.Minute

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RedirectHosts: cfg.FileHosts}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.Box().Open(sealed); err != nil {
			return up, fmt.Errorf("decrypt upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

// upstreamURL joins the base URL and a repository path, escaping each segment.
func upstreamURL(base, p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.TrimSuffix(base, "/") + "/" + strings.Join(segs, "/")
}

// remoteFile returns a remote repository's file: cached, or fetched once across the cluster. Released files and
// snapshot builds never change, so they are fetched once; metadata and non-unique snapshot files are fetched again
// after the metadata TTL, and a stale copy is served while the upstream is unreachable.
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, p string) (*artifact.Artifact, error) {
	cached, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	cfg := rp.Remote
	ttl := cfg.MetadataTTL.Std()
	if ttl <= 0 {
		ttl = defaultMetadataTTL
	}
	fixed := immutable(p)
	fresh := func(a *artifact.Artifact) bool { return a != nil && (fixed || time.Since(a.UpdatedAt) < ttl) }
	if fresh(cached) {
		return cached, nil
	}
	if cfg.Offline || (len(cfg.Include) > 0 && !pathmatch.Any(cfg.Include, p)) || pathmatch.Any(cfg.Exclude, p) {
		if cached != nil {
			return cached, nil
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	src := upstreamURL(cfg.URL, p)
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		// The file first, so a miss costs one upstream request; its checksums are computed on the way in and the
		// upstream's .sha1 is checked afterwards.
		var md5Sum, sha1Sum, sha512Sum []byte
		exp := blob.Expect{Size: -1, Checksums: []blob.Checksum{
			{Name: "md5", New: newMD5, Out: &md5Sum}, {Name: "sha1", New: newSHA1, Out: &sha1Sum},
			{Name: "sha512", New: newSHA512, Out: &sha512Sum}}}
		isMeta := strings.HasSuffix(p, "/"+metadataFile) || p == metadataFile
		if isMeta {
			exp.MaxSize = maxMetadata
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, src, exp)
		if errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // a 502, not a 400
		}
		if err != nil {
			return err
		}
		if !isMeta {
			if want := h.upstreamSHA1(ctx, up, src); want != nil && !bytes.Equal(want, sha1Sum) {
				u.Discard(ctx)
				return fmt.Errorf("%w: %s does not match the upstream's sha1 %x", remote.ErrUpstream, p, want)
			}
		}
		meta, err := json.Marshal(fileSums{MD5: hex.EncodeToString(md5Sum), SHA1: hex.EncodeToString(sha1Sum),
			SHA512: hex.EncodeToString(sha512Sum)})
		if err != nil {
			u.Discard(ctx)
			return err
		}
		opts := artifact.PutOptions{ContentType: contentType(p), Overwrite: true, Metadata: meta}
		if c, ok := parseFile(p); ok {
			opts.Package = &artifact.Package{PURL: c.purl()}
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		if opts.Package != nil && h.svc.Gate != nil {
			h.svc.Gate.Changed()
		}
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		if cached != nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
			return cached, nil
		}
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// upstreamSHA1 returns the upstream's published SHA-1 of a file, so the download is verified against it; nil if
// the upstream publishes none or it cannot be read.
func (h *handler) upstreamSHA1(ctx context.Context, up remote.Upstream, src string) []byte {
	body, _, err := h.svc.Fetcher.Fetch(ctx, up, src+".sha1", 1024)
	if err != nil {
		return nil
	}
	// The file holds the hex digest, sometimes followed by the file name.
	f := strings.Fields(string(body))
	if len(f) == 0 || len(f[0]) != 40 {
		return nil
	}
	sum, err := hex.DecodeString(f[0])
	if err != nil {
		return nil
	}
	return sum
}
