// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long cached maven-metadata.xml and non-unique snapshot files are served before they are
// fetched again.
const defaultMetadataTTL = 10 * time.Minute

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
		// upstream's .sha256 or .sha1 is checked afterwards.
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
		switch {
		case isMeta:
		case strings.HasSuffix(p, ".asc"):
			// A signature: Central publishes checksums of it too, but checking its armour costs no request.
			if err := checkSignature(ctx, u); err != nil {
				u.Discard(ctx)
				return fmt.Errorf("%w: %s: %w", remote.ErrUpstream, p, err)
			}
		default:
			if err := h.verifyUpstream(ctx, rp, up, src, p, u.Digest, sha1Sum); err != nil {
				u.Discard(ctx)
				return err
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
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, cached != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if cached != nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
			return cached, nil
		}
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// upstreamChecksums are the checksum files tried in turn for a downloaded file, strongest first: Maven Central
// publishes .sha256 and .sha512 for newer releases, and .sha1 for all. Only .sha256 is tried of the SHA-2 pair, so a
// file with no SHA-2 checksum costs one extra request.
var upstreamChecksums = []struct {
	ext    string
	hexLen int
}{{".sha256", 64}, {".sha1", 40}}

// verifyUpstream checks a downloaded file against the first checksum the upstream publishes for it. A checksum file
// the upstream answers with anything but a digest (a rate-limit or error page served as 200), or with an error, fails
// the fetch as a transient upstream error (502), so the file is not cached; the client may retry. Only when every
// checksum file is missing (404 or 410, or 401/403 as object stores answer for a missing object) is the file kept
// unverified, which is logged and counted.
func (h *handler) verifyUpstream(ctx context.Context, rp *repo.Repository, up remote.Upstream, src, p, digest string, sha1Sum []byte) error {
	var errs []error
	for _, c := range upstreamChecksums {
		want, err := h.upstreamChecksum(ctx, up, src+c.ext, c.hexLen)
		if errors.Is(err, remote.ErrNotFound) || errors.Is(err, remote.ErrAuth) {
			// Missing. Object stores without list permission answer 403 for a missing object, and the file itself
			// was just served with the same credentials, so a refusal means the same.
			continue
		}
		if err != nil {
			// Another checksum may still verify the file; if none does, this error fails the fetch.
			errs = append(errs, err)
			continue
		}
		got := sha1Sum
		if c.ext == ".sha256" {
			got, _ = hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
		}
		if !bytes.Equal(want, got) {
			return fmt.Errorf("%w: %s does not match the upstream's %s %x", remote.ErrUpstream, p, strings.TrimPrefix(c.ext, "."), want)
		}
		return nil
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: cannot verify %s against the upstream's checksums, not caching it: %w", remote.ErrUpstream, p, errors.Join(errs...))
	}
	h.svc.Log.Warn("upstream publishes no checksum for the file; caching it unverified", "repo", rp.Name, "path", p)
	metrics.UpstreamUnverified.WithLabelValues(Name, rp.Name).Inc()
	return nil
}

// upstreamChecksum fetches a checksum file and returns the digest it holds (hexLen hex digits, sometimes followed by
// the file name). A missing file is remote.ErrNotFound; a body that is not a digest is remote.ErrUpstream.
func (h *handler) upstreamChecksum(ctx context.Context, up remote.Upstream, url string, hexLen int) ([]byte, error) {
	body, _, err := h.svc.Fetcher.Fetch(ctx, up, url, 1024)
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(body))
	if len(f) > 0 && len(f[0]) == hexLen {
		if sum, err := hex.DecodeString(f[0]); err == nil {
			return sum, nil
		}
	}
	return nil, fmt.Errorf("%w: %s is not a checksum (%d bytes starting %q)", remote.ErrUpstream, url, len(body), preview(body))
}

// preview returns the start of an unexpected upstream body for an error message, as valid UTF-8.
func preview(b []byte) string {
	return remote.Truncate(strings.ToValidUTF8(string(b), "\uFFFD"), 60)
}

// checkSignature checks that a downloaded .asc is an ASCII-armoured PGP signature.
func checkSignature(ctx context.Context, u *blob.Upload) error {
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	head, err := io.ReadAll(io.LimitReader(rc, 64))
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(bytes.TrimSpace(head), []byte("-----BEGIN PGP SIGNATURE-----")) {
		return fmt.Errorf("not a PGP signature (%q)", preview(head))
	}
	return nil
}
