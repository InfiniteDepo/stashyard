// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// keyPath holds a local or virtual repository's signing key, sealed with the secrets key.
	keyPath = dirMeta + "/key"
	// trustedPath holds a remote's trusted upstream key (PEM).
	trustedPath = dirMeta + "/trusted.pem"
	// keyBits is the size of the RSA keys the server makes.
	keyBits = 3072
	// maxKey caps a PEM key read.
	maxKey = 16 << 10
	// maxResource caps a registry resource, compressed and unpacked (hex.pm's /versions is a few MiB).
	maxResource = 64 << 20
	// maxSigCache bounds the signature cache.
	maxSigCache = 4096
)

// repositoryRE matches a Hex repository name: hexpm, an organization's hexpm:<org>, or a repository's own name.
var repositoryRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,127}$`)

// errNoKey means resources cannot be signed: signing keys are stored sealed with the secrets key.
var errNoKey = errors.New("signing hex repositories needs a secrets key (secrets.key / STASHYARD_SECRETS_KEY)")

// signedName is the repository name the resources of rp carry, which clients check against the name they gave the
// repository: a replica signs with its home's key (replicated to it), under its home's name.
func signedName(rp *repo.Repository) string {
	if rp.IsReplica() {
		return rp.Local.Replica.HomeRepository(rp.Name)
	}
	return rp.Name
}

// signingKey returns the repository's RSA key: generated once (one node at a time across the cluster), stored
// sealed with the secrets key, and the same on every node.
func (h *handler) signingKey(ctx context.Context, rp *repo.Repository) (*rsa.PrivateKey, error) {
	if k, ok := h.keys.Load(rp.ID); ok {
		return k.(*rsa.PrivateKey), nil
	}
	box := h.svc.Repos.Box()
	if !box.Enabled() {
		return nil, errNoKey
	}
	load := func() (*rsa.PrivateKey, error) {
		a, err := h.svc.Artifacts.Get(ctx, rp.ID, keyPath)
		if err != nil {
			return nil, err
		}
		sealed, err := h.read(ctx, a, maxKey)
		if err != nil {
			return nil, err
		}
		der, err := box.Open(string(sealed))
		if err != nil {
			return nil, fmt.Errorf("open the signing key of %s: %w", rp.Name, err)
		}
		return x509.ParsePKCS1PrivateKey([]byte(der))
	}
	k, err := load()
	if errors.Is(err, artifact.ErrNotFound) && rp.IsReplica() {
		// A replica never makes a key of its own: its home's reaches it with replication.
		return nil, format.ErrNotReplicated
	}
	if errors.Is(err, artifact.ErrNotFound) {
		err = h.svc.Lock(ctx, func(ctx context.Context) error {
			if k, err = load(); !errors.Is(err, artifact.ErrNotFound) {
				return err
			}
			if k, err = rsa.GenerateKey(rand.Reader, keyBits); err != nil {
				return err
			}
			sealed, err := box.Seal(string(x509.MarshalPKCS1PrivateKey(k)))
			if err != nil {
				return err
			}
			upl, err := h.svc.Blobs.Ingest(ctx, strings.NewReader(sealed), blob.Expect{Size: int64(len(sealed))})
			if err != nil {
				return err
			}
			defer upl.Discard(ctx)
			_, err = h.svc.Artifacts.Put(ctx, rp.ID, keyPath, upl, artifact.PutOptions{ContentType: "application/octet-stream"})
			return err
		}, keyLock(rp.Name)...)
	}
	if err != nil {
		return nil, err
	}
	h.keys.Store(rp.ID, k)
	return k, nil
}

func publicPEM(k *rsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func parsePublicKey(b []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("not a PEM public key")
	}
	if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return k, nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("not a PEM public key")
	}
	k, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	if k.N.BitLen() < 2048 {
		return nil, errors.New("the RSA key is shorter than 2048 bits")
	}
	return k, nil
}

// signResource wraps a registry message in a Signed envelope signed by rp's key, gzipped, as clients fetch it.
func (h *handler) signResource(ctx context.Context, rp *repo.Repository, payload []byte) ([]byte, error) {
	k, err := h.signingKey(ctx, rp)
	if err != nil {
		return nil, err
	}
	return h.sign(k, payload)
}

// sign wraps payload in a Signed envelope signed with k, gzipped.
func (h *handler) sign(k *rsa.PrivateKey, payload []byte) ([]byte, error) {
	var err error
	digest := sha512.Sum512(payload)
	cacheKey := sha256.Sum256(append(digest[:], k.N.Bytes()...))
	h.sigsMu.Lock()
	sig := h.sigs[cacheKey]
	h.sigsMu.Unlock()
	if sig == nil {
		if sig, err = rsa.SignPKCS1v15(nil, k, crypto.SHA512, digest[:]); err != nil {
			return nil, err
		}
		h.sigsMu.Lock()
		if len(h.sigs) >= maxSigCache {
			clear(h.sigs)
		}
		h.sigs[cacheKey] = sig
		h.sigsMu.Unlock()
	}
	return gzipBytes((&Signed{Payload: payload, Signature: sig}).Encode())
}

func gzipBytes(b []byte) ([]byte, error) {
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// openResource unpacks a gzipped, signed registry resource and, with a key, checks its signature. It returns the
// payload.
func openResource(b []byte, key *rsa.PublicKey) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("the registry resource is not gzipped")
	}
	plain, err := io.ReadAll(io.LimitReader(zr, maxResource+1))
	if err != nil {
		return nil, fmt.Errorf("the registry resource does not unpack: %w", err)
	}
	if len(plain) > maxResource {
		return nil, fmt.Errorf("the registry resource unpacks to more than %d MiB", maxResource>>20)
	}
	s, err := DecodeSigned(plain)
	if err != nil {
		return nil, err
	}
	if key != nil {
		digest := sha512.Sum512(s.Payload)
		if len(s.Signature) == 0 || rsa.VerifyPKCS1v15(key, crypto.SHA512, digest[:], s.Signature) != nil {
			return nil, errors.New("the registry resource's signature does not verify with the trusted upstream key")
		}
	}
	return s.Payload, nil
}

// trust is what a remote's upstream resources are checked against: the key that signs them, and the repository
// name they must carry (so that a resource the same key signed for another repository, such as one of hex.pm's
// organizations, cannot be served in its place).
type trust struct {
	key        *rsa.PublicKey
	repository string
}

// trustMeta is stored with a trusted key.
type trustMeta struct {
	Repository string `json:"repository"`
}

// hexpmHost serves hex.pm's repository, whose resources are signed with hexpmPublicKey.
const hexpmHost = "repo.hex.pm"

// hexpmPublicKey is the key repo.hex.pm signs its registry resources with, as hex.pm publishes it
// (https://repo.hex.pm/public_key) and as Hex clients have it built in (hex_core's default repo_public_key). A
// remote of https://repo.hex.pm trusts it without a key being set.
const hexpmPublicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApqREcFDt5vV21JVe2QNB
Edvzk6w36aNFhVGWN5toNJRjRJ6m4hIuG4KaXtDWVLjnvct6MYMfqhC79HAGwyF+
IqR6Q6a5bbFSsImgBJwz1oadoVKD6ZNetAuCIK84cjMrEFRkELtEIPNHblCzUkkM
3rS9+DPlnfG8hBvGi6tvQIuZmXGCxF/73hU0/MyGhbmEjIKRtG6b0sJYKelRLTPW
XgK7s5pESgiwf2YC/2MGDXjAJfpfCd0RpLdvd4eRiXtVlE9qO9bND94E7PgQ/xqZ
J1i2xWFndWa6nfFnRxZmCStCOZWYYPlaxr+FZceFbpMwzTNs4g3d4tLNUcbKAIH4
0wIDAQAB
-----END PUBLIC KEY-----
`

// isHexpm reports whether a remote's upstream is hex.pm's repository itself.
func isHexpm(rp *repo.Repository) bool {
	u, err := url.Parse(rp.Remote.URL)
	return err == nil && u.Scheme == "https" && strings.EqualFold(u.Hostname(), hexpmHost) && u.Port() == "" &&
		strings.Trim(u.Path, "/") == "" && u.RawQuery == ""
}

// defaultRepository is the repository name a remote's upstream resources are expected to carry when its trusted key
// is set without one: hexpm for hex.pm and its mirrors, or the name of a Stashyard repository (/hex/<name>).
func defaultRepository(rp *repo.Repository) string {
	if u, err := url.Parse(rp.Remote.URL); err == nil {
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if n := len(segs); n >= 2 && segs[n-2] == Name && segs[n-1] != "" {
			return segs[n-1]
		}
	}
	return "hexpm"
}

// errUntrusted means a virtual repository would have to sign what nobody verified.
var errUntrusted = errors.New("has no trusted upstream key, so a virtual repository cannot vouch for its resources")

// trusted returns what a remote's upstream resources are checked against: the key set on it, or, for hex.pm, hex.pm's
// own; nil when there is neither.
func (h *handler) trusted(ctx context.Context, rp *repo.Repository) (*trust, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, trustedPath)
	if errors.Is(err, artifact.ErrNotFound) {
		if !isHexpm(rp) {
			return nil, nil
		}
		k, err := parsePublicKey([]byte(hexpmPublicKey))
		if err != nil {
			return nil, err
		}
		return &trust{key: k, repository: "hexpm"}, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := h.read(ctx, a, maxKey)
	if err != nil {
		return nil, err
	}
	k, err := parsePublicKey(b)
	if err != nil {
		return nil, err
	}
	var m trustMeta
	_ = json.Unmarshal(a.Metadata, &m)
	if m.Repository == "" {
		m.Repository = defaultRepository(rp)
	}
	return &trust{key: k, repository: m.Repository}, nil
}

// checkOrigin checks that a verified resource is the one asked for: it carries the expected repository name and,
// for a package, the package's name.
func checkOrigin(which string, payload []byte, repository string) error {
	var got string
	switch {
	case which == "names":
		n, err := DecodeNames(payload)
		if err != nil {
			return err
		}
		got = n.Repository
	case which == "versions":
		v, err := DecodeVersions(payload)
		if err != nil {
			return err
		}
		got = v.Repository
	case strings.HasPrefix(which, "packages/"):
		p, err := DecodePackage(payload)
		if err != nil {
			return err
		}
		if want := strings.TrimPrefix(which, "packages/"); p.Name != want {
			return fmt.Errorf("the resource for package %s is signed for package %q", want, p.Name)
		}
		got = p.Repository
	default:
		return nil
	}
	if got != repository {
		return fmt.Errorf("the resource is signed for repository %q, not %q", got, repository)
	}
	return nil
}

// publicKey serves the key clients verify the repository's resources with: its own (local, virtual), or the
// upstream's (remote).
func (h *handler) publicKey(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	if rp.Kind == repo.Remote {
		d, err := h.remoteDoc(ctx, rp, "public_key", docKey)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		serveDoc(w, r, d.body, "application/x-pem-file")
		return
	}
	k, err := h.signingKey(ctx, rp)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	b, err := publicPEM(&k.PublicKey)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	serveDoc(w, r, b, "application/x-pem-file")
}

// trust sets (PUT, a PEM RSA public key) or removes (DELETE) a remote's trusted upstream key. With one set, every
// registry resource from the upstream must verify with it before the remote serves or uses it.
func (h *handler) trust(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if rp.Kind != repo.Remote {
		h.fail(w, r, fmt.Errorf("%w: only remote repositories have a trusted upstream key", httpx.ErrMethod))
		return
	}
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, r, fmt.Errorf("%w: log in to manage the repository", auth.ErrUnauthenticated))
		return
	}
	if err := auth.AuthorizeEverywhereWith(h.svc.Auth, r, rp, auth.Manage); err != nil {
		h.fail(w, r, err)
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.svc.Artifacts.Delete(ctx, rp.ID, trustedPath); err != nil && !errors.Is(err, artifact.ErrNotFound) {
			h.fail(w, r, err)
			return
		}
		h.svc.Audit.Audit(r, "repository.trusted_key.delete", rp.Name, true, nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxKey+1))
	if err != nil {
		h.fail(w, r, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	k, err := parsePublicKey(b)
	if err != nil || len(b) > maxKey {
		h.fail(w, r, fmt.Errorf("%w: the body must be the upstream's RSA public key in PEM", httpx.ErrBadRequest))
		return
	}
	norm, err := publicPEM(k)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// The repository name the upstream's resources must carry: ?repository=, or else the default for the upstream.
	m := trustMeta{Repository: r.URL.Query().Get("repository")}
	if m.Repository == "" {
		m.Repository = defaultRepository(rp)
	}
	if !repositoryRE.MatchString(m.Repository) {
		h.fail(w, r, fmt.Errorf("%w: repository must be a Hex repository name", httpx.ErrBadRequest))
		return
	}
	meta, _ := json.Marshal(m)
	if err := h.putFile(ctx, rp, trustedPath, norm, "application/x-pem-file", meta); err != nil {
		h.fail(w, r, err)
		return
	}
	h.svc.Audit.Audit(r, "repository.trusted_key.put", rp.Name, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) putFile(ctx context.Context, rp *repo.Repository, p string, b []byte, ct string, meta json.RawMessage) error {
	u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
	if err != nil {
		return err
	}
	defer u.Discard(ctx)
	_, err = h.svc.Artifacts.Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: ct, Overwrite: true, Internal: true, Metadata: meta})
	return err
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// serveDoc serves a generated or cached document with an ETag of its content.
func serveDoc(w http.ResponseWriter, r *http.Request, b []byte, ct string) {
	sum := sha256.Sum256(b)
	etag := fmt.Sprintf(`"%x"`, sum[:16])
	hd := w.Header()
	hd.Set("ETag", etag)
	hd.Set("Cache-Control", "private, max-age=0, must-revalidate")
	hd.Set("X-Content-Type-Options", "nosniff")
	for t := range strings.SplitSeq(r.Header.Get("If-None-Match"), ",") {
		if strings.TrimPrefix(strings.TrimSpace(t), "W/") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	hd.Set("Content-Type", ct)
	hd.Set("Content-Length", fmt.Sprint(len(b)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) // #nosec G705 -- registry resources and keys, served with their own types and nosniff
	}
}
