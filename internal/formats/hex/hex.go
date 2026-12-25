// SPDX-License-Identifier: Apache-2.0

// Package hex serves Hex packages (Elixir and Erlang, for mix and rebar3) through the Hex repository protocol and
// the publishing part of the Hex API, with local, remote (a caching proxy of https://repo.hex.pm or any Hex
// repository) and virtual repositories:
//
//	GET    /hex/<repo>/names                                          every package (signed registry resource)
//	GET    /hex/<repo>/versions                                       every package's versions (signed)
//	GET    /hex/<repo>/packages/<name>                                a package's releases (signed)
//	GET    /hex/<repo>/tarballs/<name>-<version>.tar                  a release's tarball
//	GET    /hex/<repo>/public_key                                     the key the resources are signed with
//	GET    /hex/<repo>/keys/intermediate, keys/signing                a remote's upstream key lists
//	PUT    /hex/<repo>/public_key[?repository=], DELETE               a remote's trusted upstream key (manage)
//	POST   /hex/<repo>/api/publish                                    mix hex.publish, rebar3 hex publish
//	POST   /hex/<repo>/api/packages/<name>/releases                   the same, as older clients send it
//	DELETE /hex/<repo>/api/packages/<name>/releases/<version>         revert (delete) a release
//	POST   /hex/<repo>/api/packages/<name>/releases/<version>/retire  retire a release; DELETE unretires it (delete)
//	GET    /hex/<repo>/api/packages/<name>                            a package, as mix hex.info shows it
//
// The API paths are also served under api/repos/<organization>/, as clients send them with an organization.
//
// Local and virtual repositories build their registry resources from what they hold and sign them with the
// repository's own RSA key (SHA-512), stored sealed with the server's secrets key; the resources name the
// repository itself, so clients add it under its own name with its public key. Remote repositories pass the
// upstream's signed resources through unchanged (clients keep trusting the upstream's key), and, once an
// administrator puts the upstream's public key, check every resource against it before using it.
//
// The repository stores:
//
//	<name>/<name>-<version>.tar     a release's tarball, with its checksums, requirements and retirement
//	_hex/key                        the signing key, sealed (local, virtual)
//	_hex/trusted.pem                a remote's trusted upstream key
//	_hex/remote/...                 a remote's cached registry resources
//
// mix and rebar3 send an API key as the bare value of the Authorization header.
package hex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Name is the format identifier.
const Name = "hex"

// dirMeta holds the signing key, a remote's trusted key and its cached registry resources.
const dirMeta = "_hex"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// nameRE is a package name as Hex accepts it.
	nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)
	// versionRE is a semantic version, as Hex requires.
	versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show tarballs, not the keys or cached resources.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// SealedFiles implements format.Sealer: the signing key is stored sealed.
func (Format) SealedFiles() []format.SealedFile {
	return []format.SealedFile{{Path: keyPath, Lock: keyLock}}
}

// keyLock names the lock under which a repository's signing key is created (and re-wrapped).
func keyLock(repository string) []string { return []string{Name, "key", repository} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, sigs: map[[32]byte][]byte{}, fails: map[string]keyListFailure{}}
}

func init() {
	// Keys and a remote's cached resources are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc  *format.Services
	keys sync.Map // repository ID -> *rsa.PrivateKey

	// sigs caches signatures by the SHA-256 of what they sign: a registry resource is signed again only when it
	// changes.
	sigsMu sync.Mutex
	sigs   map[[32]byte][]byte

	// fails holds this node's failed key-list fetches, by repository ID and cache path, until they may be tried
	// again.
	failMu sync.Mutex
	fails  map[string]keyListFailure
}

// tarballName is a release's tarball file name.
func tarballName(name, version string) string { return name + "-" + version + ".tar" }

// tarballPath is where a release's tarball is stored, and the path permissions apply to.
func tarballPath(name, version string) string { return name + "/" + tarballName(name, version) }

func purl(name, version string) string { return "pkg:hex/" + name + "@" + version }

// parseTarball splits <name>-<version>.tar (names have no "-").
func parseTarball(f string) (string, string, bool) {
	base, ok := strings.CutSuffix(f, ".tar")
	name, version, found := strings.Cut(base, "-")
	if !ok || !found || !nameRE.MatchString(name) || !versionRE.MatchString(version) {
		return "", "", false
	}
	return name, version, true
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// mix and rebar3 send the key as the whole header; the server takes keys as bearer tokens.
	if v := strings.TrimSpace(r.Header.Get("Authorization")); v != "" && !strings.Contains(v, " ") {
		r.Header.Set("Authorization", "Bearer "+v)
	}
	repoName, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	rp, err := h.svc.Repos.Get(r.Context(), repoName)
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, repoName)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	if api, ok := strings.CutPrefix(rest, "api/"); ok {
		h.api(w, r, rp, api)
		return
	}
	segs := strings.Split(rest, "/")
	switch {
	case rest == "public_key" && get:
		h.publicKey(w, r, rp)
	case rest == "public_key" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		h.trust(w, r, rp)
	case !get && (rest == "names" || rest == "versions" || (len(segs) == 2 && (segs[0] == "packages" || segs[0] == "tarballs"))):
		h.fail(w, r, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
	case len(segs) == 2 && segs[0] == "keys" && (segs[1] == "intermediate" || segs[1] == "signing") && get:
		h.keyList(w, r, rp, segs[1])
	case rest == "names" || rest == "versions":
		h.listing(w, r, rp, rest)
	case len(segs) == 2 && segs[0] == "packages" && nameRE.MatchString(segs[1]):
		h.packageResource(w, r, rp, segs[1])
	case len(segs) == 2 && segs[0] == "tarballs":
		name, version, ok := parseTarball(segs[1])
		if !ok {
			h.fail(w, r, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
			return
		}
		h.download(w, r, rp, name, version)
	default:
		h.fail(w, r, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// api routes the Hex API's publishing paths.
func (h *handler) api(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) >= 2 && segs[0] == "repos" {
		segs = segs[2:] // an organization: this repository is the only one
	}
	n := len(segs)
	pkg := func() (string, bool) { return segs[1], n >= 2 && segs[0] == "packages" && nameRE.MatchString(segs[1]) }
	name, isPkg := "", false
	if n >= 2 {
		name, isPkg = pkg()
	}
	isRelease := isPkg && n >= 4 && segs[2] == "releases" && versionRE.MatchString(segs[3])
	switch {
	case n == 1 && segs[0] == "publish" && r.Method == http.MethodPost:
		h.publish(w, r, rp, "")
	case isPkg && n == 3 && segs[2] == "releases" && r.Method == http.MethodPost:
		h.publish(w, r, rp, name)
	case isPkg && n == 2 && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.packageInfo(w, r, rp, name)
	case isRelease && n == 4 && r.Method == http.MethodDelete:
		h.revert(w, r, rp, name, segs[3])
	case isRelease && n == 4 && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.releaseInfo(w, r, rp, name, segs[3])
	case isRelease && n == 5 && segs[4] == "retire" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		h.retire(w, r, rp, name, segs[3])
	case isRelease && n == 5 && segs[4] == "docs":
		h.fail(w, r, fmt.Errorf("%w: this repository keeps no documentation; publish with mix hex.publish package", httpx.ErrNotFound))
	default:
		h.fail(w, r, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// wantsETF reports whether the client asked for answers as Erlang terms, as mix and rebar3 do.
func wantsETF(r *http.Request) bool { return strings.Contains(r.Header.Get("Accept"), etfContentType) }

// reply answers an API request, as Erlang terms or JSON, whichever the client accepts.
func reply(w http.ResponseWriter, r *http.Request, status int, v map[string]any) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if wantsETF(r) {
		if b, err := encodeETF(v); err == nil {
			w.Header().Set("Content-Type", etfContentType)
			w.WriteHeader(status)
			_, _ = w.Write(b)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers with the status httpx gives err, in the Hex API's error form.
func (h *handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	status := httpx.Status(err)
	msg := httpx.Message(w, h.svc.Log, status, err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="stashyard"`)
	}
	reply(w, r, status, map[string]any{"status": status, "message": msg})
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// allMembers returns the hex members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// deployTarget resolves where a publish goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	switch rp.Kind {
	case repo.Local:
		return rp, nil
	case repo.Virtual:
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		t, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		if t.Format != Name || t.Kind != repo.Local {
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local hex repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept publishes", httpx.ErrMethod)
}

// protectMetadata keeps keys and a remote's cached resources whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
