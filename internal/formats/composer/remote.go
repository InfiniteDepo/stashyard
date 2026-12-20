// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- Composer's dist checksum is SHA-1; it is checked, not relied on for signing
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	defaultMetadataTTL = 10 * time.Minute
	maxArchive         = 4 << 30
	tokenPath          = dirMeta + "/github-token"
)

// defaultFileHosts are where well-known repositories serve archives, for remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{
	"repo.packagist.org": {"api.github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"},
	"packagist.org":      {"api.github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"},
}

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: fileHosts(rp)}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

// fileHosts lists the hosts other than the upstream's that a remote fetches archives from.
func fileHosts(rp *repo.Repository) []string {
	if len(rp.Remote.FileHosts) > 0 {
		return rp.Remote.FileHosts
	}
	if u, err := url.Parse(rp.Remote.URL); err == nil {
		return defaultFileHosts[u.Host]
	}
	return nil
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

// cacheMeta is a cached archive's metadata: the upstream URL it came from.
type cacheMeta struct {
	URL string `json:"url"`
}

// cachedDoc returns an upstream metadata document cached at p: cached for the metadata TTL, fetched once across
// the cluster when missing or older, and served from cache when the upstream is unreachable.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link string, check func([]byte) error) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	fresh := func(a *artifact.Artifact) bool { return time.Since(a.UpdatedAt) < metadataTTL(rp) }
	if a == nil || (!fresh(a) && !rp.Remote.Offline) {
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
			// A document that does not parse (an error page, say) never replaces the cached one.
			if err := checkUpload(ctx, u, check); err != nil {
				return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
			}
			_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
			return err
		}
		if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, a != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
			if a == nil || errors.Is(err, remote.ErrNotFound) {
				return nil, err
			}
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
		} else if a, err = h.svc.Artifacts.Get(ctx, rp.ID, p); err != nil {
			return nil, err
		}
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

// metadataURL returns the upstream URL of a package's metadata, from the metadata-url its packages.json names.
func (h *handler) metadataURL(ctx context.Context, rp *repo.Repository, name string, dev bool) (string, error) {
	base := strings.TrimSuffix(rp.Remote.URL, "/")
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/packages.json", base+"/packages.json", func(b []byte) error {
		var root struct {
			MetadataURL string `json:"metadata-url"`
		}
		if json.Unmarshal(b, &root) != nil || root.MetadataURL == "" {
			return errors.New("not a Composer 2 packages.json (no metadata-url)")
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	var root struct {
		MetadataURL string `json:"metadata-url"`
	}
	if json.Unmarshal(b, &root) != nil || root.MetadataURL == "" {
		return "", fmt.Errorf("%w: the upstream is not a Composer 2 repository (no metadata-url)", remote.ErrUpstream)
	}
	bu, err := url.Parse(base + "/")
	if err != nil {
		return "", err
	}
	const placeholder = "stashyard-package-placeholder"
	mu, err := bu.Parse(strings.Replace(root.MetadataURL, "%package%", placeholder, 1))
	if err != nil || !strings.Contains(mu.Path, placeholder) {
		return "", fmt.Errorf("%w: the upstream's metadata-url is invalid", remote.ErrUpstream)
	}
	if mu.Host != bu.Host {
		return "", fmt.Errorf("%w: the upstream's metadata-url is on another host", remote.ErrUpstream)
	}
	if dev {
		name += "~dev"
	}
	return strings.Replace(mu.String(), placeholder, name, 1), nil
}

// remoteVersions returns a remote package's versions (tagged, or dev), expanded, with only those that have a zip
// archive (versions only a VCS checkout provides are left out).
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository, name string, dev bool) ([]map[string]json.RawMessage, error) {
	if !allowed(rp.Remote, name) {
		return nil, nil
	}
	link, err := h.metadataURL(ctx, rp, name, dev)
	if err != nil {
		return nil, err
	}
	p := dirMeta + "/p2/" + name + ".json"
	if dev {
		p = dirMeta + "/p2/" + name + "~dev.json"
	}
	b, err := h.cachedDoc(ctx, rp, p, link, func(b []byte) error {
		_, err := versions(b, name)
		return err
	})
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	all, err := versions(b, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, name, err) //nolint:errorlint // upstream data
	}
	out := all[:0]
	for _, v := range all {
		_, normal := normalizeVersion(str(v, "version"))
		if _, ok := distOf(v); ok && normal && versionRE.MatchString(str(v, "version")) {
			out = append(out, v)
		}
	}
	return out, nil
}

// distKey names a remote version's archive: its version and reference (a commit or tag), or a hash of its URL.
// The version is part of it: two versions on one commit are two artifacts, each with its own package URL.
func distKey(version string, d dist) string {
	if k := version + "-" + d.Reference; d.Reference != "" && keyRE.MatchString(k) {
		return k
	}
	s := sha256.Sum256([]byte(d.URL))
	return version + "-" + hex.EncodeToString(s[:16])
}

// remoteArchive returns a remote version's archive: cached, or fetched from where its metadata points and kept
// (a reference names fixed content). A SHA-1 the metadata lists is checked; Packagist lists none.
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, name, key string) (*artifact.Artifact, error) {
	p := name + "/" + key + ".zip"
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	if rp.Remote.Offline || !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	var found map[string]json.RawMessage
	var d dist
	for _, dev := range []bool{false, true} {
		vs, err := h.remoteVersions(ctx, rp, name, dev)
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			if dv, _ := distOf(v); distKey(str(v, "version"), dv) == key {
				found, d = v, dv
				break
			}
		}
		if found != nil {
			break
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, link, err := h.fileSource(ctx, rp, d.URL)
	if err != nil {
		return nil, err
	}
	meta, _ := json.Marshal(cacheMeta{URL: link})
	opts := artifact.PutOptions{ContentType: "application/zip", Metadata: meta,
		Package: &artifact.Package{PURL: purlOf(name, str(found, "version"))}}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxArchive})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if sum := strings.ToLower(d.Shasum); len(sum) == 40 {
			if err := sha1Matches(ctx, u, sum); err != nil {
				return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
			}
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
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

func sha1Matches(ctx context.Context, u *blob.Upload, want string) error {
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	hs := sha1.New() // #nosec G401 -- see the import
	if _, err := io.Copy(hs, rc); err != nil {
		return err
	}
	if got := hex.EncodeToString(hs.Sum(nil)); got != want {
		return fmt.Errorf("SHA-1 %s, the metadata lists %s", got, want)
	}
	return nil
}

// fileSource decides how an archive the upstream's metadata links is fetched. Repositories serve archives from
// other hosts (Packagist links GitHub, GitLab and Bitbucket), but only from hosts the remote allows
// (remote.fileHosts, or the defaults for packagist.org), so metadata cannot point the server at an arbitrary,
// possibly internal, address. From another host an archive is never fetched over plain http from an https
// upstream and gets none of the upstream's credentials; only api.github.com gets the remote's GitHub token.
func (h *handler) fileSource(ctx context.Context, rp *repo.Repository, link string) (remote.Upstream, string, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return up, "", err
	}
	base, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return up, "", err
	}
	u, err := url.Parse(link)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return up, "", fmt.Errorf("%w: invalid archive URL", remote.ErrUpstream)
	}
	u.User = nil
	if u.Host == base.Host {
		u.Scheme = base.Scheme
		return up, u.String(), nil
	}
	if !slices.Contains(fileHosts(rp), u.Host) {
		return up, "", fmt.Errorf("%w: the upstream links an archive on %s, which remote.fileHosts does not list", remote.ErrUpstream, u.Host)
	}
	if u.Scheme != "https" && base.Scheme == "https" {
		return up, "", fmt.Errorf("%w: the upstream links an archive over plain http on another host", remote.ErrUpstream)
	}
	up.Username, up.Password = "", ""
	if u.Host == "api.github.com" {
		if tok, err := h.token(ctx, rp); err != nil {
			return up, "", err
		} else if tok != "" {
			up.Password = tok // sent as a bearer token; GitHub's redirect to codeload drops it
		}
	}
	return up, u.String(), nil
}

// token returns a remote's GitHub token, or "".
func (h *handler) token(ctx context.Context, rp *repo.Repository) (string, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, tokenPath)
	if errors.Is(err, artifact.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	b, err := h.read(ctx, a, 1<<16)
	if err != nil {
		return "", err
	}
	return h.svc.Repos.OpenPassword(string(b))
}

// githubToken stores (PUT, the token as the body) or removes (DELETE) a remote's GitHub token, which raises
// GitHub's rate limit for archive downloads. It is stored sealed and sent only to api.github.com.
func (h *handler) githubToken(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to manage the repository", auth.ErrUnauthenticated))
		return
	}
	if err := auth.AuthorizeEverywhereWith(h.svc.Auth, r, rp, auth.Manage); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind != repo.Remote {
		h.fail(w, fmt.Errorf("%w: only remote repositories have a GitHub token", httpx.ErrMethod))
		return
	}
	if r.Method == http.MethodDelete {
		err := h.svc.Lock(ctx, func(ctx context.Context) error {
			return h.svc.Artifacts.Delete(ctx, rp.ID, tokenPath)
		}, tokenLock(rp.Name)...)
		if err != nil && !errors.Is(err, artifact.ErrNotFound) {
			h.fail(w, err)
			return
		}
		h.svc.Audit.Audit(r, "repository.github-token.delete", rp.Name, true, nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	tok := strings.TrimSpace(string(b))
	if err != nil || tok == "" || len(b) > 4096 || strings.ContainsAny(tok, " \t\r\n") {
		h.fail(w, fmt.Errorf("%w: send the token as the request body", httpx.ErrBadRequest))
		return
	}
	if !h.svc.Repos.Box().Enabled() {
		h.fail(w, fmt.Errorf("%w: storing a token needs a secrets key", httpx.ErrBadRequest))
		return
	}
	sealed, err := h.svc.Repos.Box().Seal(tok)
	if err != nil {
		h.fail(w, err)
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader([]byte(sealed)), blob.Expect{Size: int64(len(sealed))})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	// Under the token's lock, so that "stashyard admin rewrap" cannot write back the token this replaces.
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		_, err := h.svc.Artifacts.Put(ctx, rp.ID, tokenPath, upl, artifact.PutOptions{ContentType: "application/octet-stream", Overwrite: true})
		return err
	}, tokenLock(rp.Name)...)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Audit.Audit(r, "repository.github-token.set", rp.Name, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// checkUpload runs check over an upload's content.
func checkUpload(ctx context.Context, u *blob.Upload, check func([]byte) error) error {
	if check == nil {
		return nil
	}
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxMetadata))
	if err != nil {
		return err
	}
	return check(b)
}
