// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	defaultMetadataTTL = 10 * time.Minute
	maxTarball         = 1 << 30
)

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std()}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

// allowed applies the remote's include and exclude patterns to a package, as the folder <name>/ its tarballs are
// stored in.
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

// docKind is what an upstream document is, which decides how it is checked.
type docKind int

const (
	// docSigned is a registry resource: gzipped and signed.
	docSigned docKind = iota
	// docKey is the upstream's public key (PEM).
	docKey
	// docKeyList is one of the key lists (keys/intermediate, keys/signing) clients with root keys check the
	// registry's signing keys against; they verify it themselves. Clients fetch key lists without credentials
	// (hex_core sends no repository key with them), so they are fetched from the upstream without the remote's
	// credentials too, and served to anyone.
	docKeyList
	// docKeyListAuth is a key list fetched with the remote's credentials, for an upstream that wants them. It is
	// cached apart from docKeyList and served only to callers that may read the repository.
	docKeyListAuth
)

// keyListRetry is how long a failed key-list fetch is remembered: until then the upstream is not asked again, and
// callers get the cached copy, if there is one, or the same error. Clients ask for the key lists on every command,
// so an upstream that fails them would otherwise be asked on every request.
const keyListRetry = 30 * time.Second

// keyListFailure is a failed key-list fetch, remembered until a time.
type keyListFailure struct {
	err   error
	until time.Time
}

// keyListFailed returns the remembered failure of the key-list fetch k, if it has not expired.
func (h *handler) keyListFailed(k string) error {
	h.failMu.Lock()
	defer h.failMu.Unlock()
	if f, ok := h.fails[k]; ok && time.Now().Before(f.until) {
		return f.err
	}
	return nil
}

// rememberKeyListFailure remembers that the key-list fetch k failed with err, if err is the upstream's answer (not,
// say, a database error or a cancelled request), and drops expired failures.
func (h *handler) rememberKeyListFailure(k string, err error) {
	if !errors.Is(err, remote.ErrNotFound) && !errors.Is(err, remote.ErrAuth) && !errors.Is(err, remote.ErrUpstream) {
		return
	}
	now := time.Now()
	h.failMu.Lock()
	defer h.failMu.Unlock()
	for k, f := range h.fails {
		if !now.Before(f.until) {
			delete(h.fails, k)
		}
	}
	h.fails[k] = keyListFailure{err: err, until: now.Add(keyListRetry)}
}

// isKeyList reports whether kind is a key list, fetched with or without the remote's credentials.
func isKeyList(kind docKind) bool { return kind == docKeyList || kind == docKeyListAuth }

// maxKeyList caps a key list, as hex_core does.
const maxKeyList = 64 << 10

// doc is an upstream document as the upstream served it, with the x-hex-freshness header that came with it
// (clients that hold the registry's root keys require it).
type doc struct {
	body      []byte
	freshness string
}

// docMeta is the metadata a cached document is stored with.
type docMeta struct {
	Freshness string `json:"freshness,omitempty"`
}

// freshnessHeader is the signed header with which repo.hex.pm says how long a resource stays valid.
const freshnessHeader = "X-Hex-Freshness"

// remoteDoc returns an upstream document (names, versions, packages/<name>, public_key or a key list) as the
// upstream served it: cached for the metadata TTL, fetched once across the cluster when missing or older, and
// served from cache when the upstream is unreachable. Registry resources are checked against the remote's trusted
// key, if it has one, before a fetched copy replaces the cached one and again on every use. A failed key-list fetch
// is not tried again for keyListRetry.
func (h *handler) remoteDoc(ctx context.Context, rp *repo.Repository, which string, kind docKind) (*doc, error) {
	if name, ok := strings.CutPrefix(which, "packages/"); ok && !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, name)
	}
	limit := int64(maxResource)
	if kind != docSigned {
		limit = maxKeyList
	}
	check := func(b []byte) error {
		switch kind {
		case docKey:
			_, err := parsePublicKey(b)
			return err
		case docKeyList, docKeyListAuth:
			return nil
		}
		t, err := h.trusted(ctx, rp)
		if err != nil {
			return err
		}
		if t == nil {
			_, err = openResource(b, nil)
		} else if payload, oerr := openResource(b, t.key); oerr != nil {
			err = oerr
		} else {
			err = checkOrigin(which, payload, t.repository)
		}
		if err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, which, err) //nolint:errorlint // reported
		}
		return nil
	}
	p := dirMeta + "/remote/" + which
	if kind == docKeyListAuth {
		p = dirMeta + "/remote/credentialed/" + which
	}
	failKey := fmt.Sprintf("%d\x00%s", rp.ID, p)
	load := func(a *artifact.Artifact) (*doc, error) {
		b, err := h.read(ctx, a, limit)
		if err != nil {
			return nil, err
		}
		var m docMeta
		_ = json.Unmarshal(a.Metadata, &m)
		return &doc{body: b, freshness: m.Freshness}, nil
	}
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	var cached *doc
	if a != nil {
		if cached, err = load(a); err != nil {
			return nil, err
		}
		if check(cached.body) != nil {
			cached, a = nil, nil // checked again on every use: the trusted key may have changed since
		}
	}
	fresh := func(a *artifact.Artifact) bool { return time.Since(a.UpdatedAt) < metadataTTL(rp) }
	if a != nil && (fresh(a) || rp.Remote.Offline) {
		return cached, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	if isKeyList(kind) {
		if err := h.keyListFailed(failKey); err != nil {
			if cached != nil {
				return cached, nil
			}
			return nil, err
		}
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	if kind == docKeyList {
		up.Username, up.Password = "", "" // served to anyone: nothing the remote's credentials give access to
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		b, resp, err := h.svc.Fetcher.Fetch(ctx, up, strings.TrimSuffix(rp.Remote.URL, "/")+"/"+which, limit)
		if err != nil {
			return err
		}
		if err := check(b); err != nil {
			return err
		}
		m, _ := json.Marshal(docMeta{Freshness: resp.Header.Get(freshnessHeader)})
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream",
			Overwrite: true, Metadata: m})
		return err
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, a != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if isKeyList(kind) {
			h.rememberKeyListFailure(failKey, err)
		}
		if a == nil || errors.Is(err, remote.ErrNotFound) {
			return nil, err
		}
		h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
		return cached, nil
	}
	if a, err = h.svc.Artifacts.Get(ctx, rp.ID, p); err != nil {
		return nil, err
	}
	d, err := load(a)
	if err != nil {
		return nil, err
	}
	return d, check(d.body)
}

// remotePayload returns an upstream registry resource's payload, checked as remoteDoc checks it. With vouch, for a
// virtual repository that signs what it builds from the payload, the remote must have a trusted key (its own, or
// hex.pm's): the payload is then verified with it and carries the expected repository name.
func (h *handler) remotePayload(ctx context.Context, rp *repo.Repository, which string, vouch bool) ([]byte, error) {
	t, err := h.trusted(ctx, rp)
	if err != nil {
		return nil, err
	}
	if t == nil && vouch {
		// The message names no repository: the caller may read the virtual repository, not its members.
		h.svc.Log.Warn("a virtual repository cannot use a remote member without a trusted upstream key; "+
			"set it with PUT /hex/<remote>/public_key", "remote", rp.Name)
		return nil, httpx.Public(fmt.Errorf("%w: a remote member %v; an administrator sets the upstream's key "+
			"with PUT /hex/<remote>/public_key", remote.ErrUpstream, errUntrusted))
	}
	d, err := h.remoteDoc(ctx, rp, which, docSigned)
	if err != nil {
		return nil, err
	}
	var key *rsa.PublicKey
	if t != nil {
		key = t.key
	}
	payload, err := openResource(d.body, key)
	if err == nil && t != nil {
		err = checkOrigin(which, payload, t.repository)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, which, err) //nolint:errorlint // reported
	}
	return payload, nil
}

// remotePackage returns the upstream's releases of a package.
func (h *handler) remotePackage(ctx context.Context, rp *repo.Repository, name string, vouch bool) (*Package, error) {
	payload, err := h.remotePayload(ctx, rp, "packages/"+name, vouch)
	if err != nil {
		return nil, err
	}
	p, err := DecodePackage(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: packages/%s: %v", remote.ErrUpstream, name, err) //nolint:errorlint // reported
	}
	if p.Name != name {
		return nil, fmt.Errorf("%w: asked for package %s, the upstream answered for %q", remote.ErrUpstream, name, p.Name)
	}
	return p, nil
}

// remoteVersions returns the upstream's packages and their versions.
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository, vouch bool) (*Versions, error) {
	payload, err := h.remotePayload(ctx, rp, "versions", vouch)
	if err != nil {
		return nil, err
	}
	v, err := DecodeVersions(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: versions: %v", remote.ErrUpstream, err) //nolint:errorlint // reported
	}
	return v, nil
}

// remoteTarball returns a remote release's tarball: cached, or fetched once from the upstream, checked against the
// checksums the upstream's package resource gives (the outer checksum, or else the inner one), and kept (a
// release never changes).
func (h *handler) remoteTarball(ctx context.Context, rp *repo.Repository, name, version string, vouch bool) (*artifact.Artifact, error) {
	p := tarballPath(name, version)
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, name)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	pkg, err := h.remotePackage(ctx, rp, name, vouch)
	if err != nil {
		return nil, err
	}
	var rel *Release
	for i := range pkg.Releases {
		if pkg.Releases[i].Version == version {
			rel = &pkg.Releases[i]
		}
	}
	if rel == nil {
		return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, name, version)
	}
	if len(rel.OuterChecksum) != 0 && len(rel.OuterChecksum) != sha256.Size || len(rel.OuterChecksum) == 0 && len(rel.InnerChecksum) != sha256.Size {
		return nil, fmt.Errorf("%w: the upstream gives no usable checksum for %s %s", remote.ErrUpstream, name, version)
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
		exp := blob.Expect{Size: -1, MaxSize: maxTarball}
		if len(rel.OuterChecksum) > 0 {
			exp.Digest = "sha256:" + hex.EncodeToString(rel.OuterChecksum)
		}
		u, _, err := h.svc.Fetcher.Download(ctx, up, strings.TrimSuffix(rp.Remote.URL, "/")+"/tarballs/"+tarballName(name, version), exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		inner := rel.InnerChecksum
		if len(rel.OuterChecksum) == 0 {
			info, err := h.tarballInfo(ctx, u)
			if err != nil {
				return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported
			}
			if !bytes.Equal(info.Inner, rel.InnerChecksum) || info.Name != name || info.Version != version {
				return fmt.Errorf("%w: %s does not match the checksum the upstream lists", remote.ErrUpstream, p)
			}
		}
		b, _ := json.Marshal(meta{Inner: hex.EncodeToString(inner), Dependencies: rel.Dependencies, Retired: rel.Retired})
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream",
			Metadata: b, Package: &artifact.Package{PURL: purl(name, version)}}); err != nil {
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

// tarballInfo reads an ingested tarball.
func (h *handler) tarballInfo(ctx context.Context, u *blob.Upload) (*tarballInfo, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return readTarball(rc)
}
