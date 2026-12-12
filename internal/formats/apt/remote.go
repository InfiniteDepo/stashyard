// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMetadataTTL is how long a cached Release file is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// permanent marks cached files that never change upstream (pool files, index files pinned by digest).
const permanent time.Duration = -1

const (
	maxRelease = 16 << 20  // an upstream InRelease, Release or Release.gpg
	maxIndex   = 512 << 20 // an upstream index file (Packages, Contents, Translation), compressed
	maxPool    = 4 << 30   // a package
	maxKeyring = 1 << 20   // a remote's trusted keyring
	// trustedPath is where a remote keeps the keyring its upstream's release files must be signed with.
	trustedPath = dirMeta + "/trusted.gpg"
)

// errStale means an upstream file is not what the index or Release that lists it says: the upstream has moved
// on since, or the download is bad.
var errStale = errors.New("the upstream file does not match its index")

// dirMeta holds a remote's trusted keyring.
const dirMeta = "_apt"

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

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

// allowed applies the remote's include and exclude patterns to a path (pool/... or dists/...).
func allowed(cfg *repo.RemoteConfig, p string) bool {
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

// repoBase is the upstream archive's root URL, ending in "/": dists/ and pool/ are below it.
func repoBase(rp *repo.Repository) string { return strings.TrimSuffix(rp.Remote.URL, "/") + "/" }

// cached returns the upstream file at p (a path under the archive root, also where it is cached): cached, or
// fetched once across the cluster when missing, older than ttl or (with exp.Digest) not what is expected. A stale
// copy is served when the upstream is unreachable, but never one that does not match exp.Digest.
func (h *handler) cached(ctx context.Context, rp *repo.Repository, p string, ttl time.Duration, exp blob.Expect,
	opts artifact.PutOptions) (*artifact.Artifact, error) {
	if !allowed(rp.Remote, p) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, p)
	}
	good := func(a *artifact.Artifact) bool {
		return (exp.Digest == "" || a.Digest == exp.Digest) && (ttl == permanent || time.Since(a.UpdatedAt) < ttl)
	}
	cachedA, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if cachedA != nil && (good(cachedA) || (rp.Remote.Offline && (exp.Digest == "" || cachedA.Digest == exp.Digest))) {
		return cachedA, nil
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
		return err == nil && good(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, _, err := h.svc.Fetcher.Download(ctx, up, repoBase(rp)+escapePath(p), exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			// The upstream's file is not what its index says: an upstream error (502), not the client's.
			return fmt.Errorf("%w: %w: %s: %v", remote.ErrUpstream, errStale, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		opts.Overwrite = true
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p+"\x00"+exp.Digest, done, fetch); err != nil {
		if cachedA != nil && exp.Digest == "" && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
			return cachedA, nil
		}
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// escapePath escapes each segment of an archive path for a URL (Debian versions hold + and ~, epochs :).
func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// releaseFile is an upstream Release, as read from InRelease (or Release and Release.gpg).
type releaseFile struct {
	fields paragraph
	sha256 map[string]indexFile // listed files by path below dists/<dist>/
	date   time.Time
	digest string // of the cached InRelease or Release, for generated files' inputs
}

type indexFile struct {
	sha256 string
	size   int64
}

// parseRelease reads a Release file's fields and SHA256 list.
func parseRelease(b []byte) (*releaseFile, error) {
	rel := &releaseFile{sha256: map[string]indexFile{}}
	if err := readParagraphs(bytes.NewReader(b), func(p paragraph) error {
		if rel.fields == nil {
			rel.fields = p
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if rel.fields == nil {
		return nil, errors.New("empty Release file")
	}
	for line := range strings.SplitSeq(rel.fields.get("SHA256"), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || !sha256RE.MatchString(f[0]) {
			continue
		}
		size, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || size < 0 || artifact.ValidatePath(f[2]) != nil {
			continue
		}
		rel.sha256[f[2]] = indexFile{sha256: f[0], size: size}
	}
	if d := rel.fields.get("Date"); d != "" {
		for _, layout := range []string{time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 MST", "Mon, 2 Jan 2006 15:04:05 -0700"} {
			if t, err := time.Parse(layout, d); err == nil {
				rel.date = t.UTC()
				break
			}
		}
	}
	return rel, nil
}

func (h *handler) readArtifact(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// trustedKeys returns the keyring a remote's upstream release files must be signed with, or nil if it has none.
func (h *handler) trustedKeys(ctx context.Context, rp *repo.Repository) (openpgp.EntityList, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, trustedPath)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := h.readArtifact(ctx, a, maxKeyring)
	if err != nil {
		return nil, err
	}
	return readKeyring(b)
}

func readKeyring(b []byte) (openpgp.EntityList, error) {
	keys, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(b))
	if err != nil {
		keys, err = openpgp.ReadKeyRing(bytes.NewReader(b))
	}
	if err != nil || len(keys) == 0 {
		return nil, errors.New("not an OpenPGP public keyring (binary or armored)")
	}
	return keys, nil
}

// release returns the remote's verified Release for a distribution: from InRelease, or Release and Release.gpg
// when the upstream has no InRelease. With a trusted keyring, the signature must verify against it. A forced
// call fetches the Release again, whatever its age.
func (h *handler) release(ctx context.Context, rp *repo.Repository, dist string, force bool) (*releaseFile, error) {
	keys, err := h.trustedKeys(ctx, rp)
	if err != nil {
		return nil, err
	}
	ttl := metadataTTL(rp)
	if force {
		ttl = 0
	}
	base := "dists/" + dist + "/"
	exp := blob.Expect{Size: -1, MaxSize: maxRelease}
	var signed []byte
	in, err := h.cached(ctx, rp, base+"InRelease", ttl, exp, artifact.PutOptions{ContentType: "text/plain"})
	switch {
	case err == nil:
		b, err := h.readArtifact(ctx, in, maxRelease)
		if err != nil {
			return nil, err
		}
		block, _ := clearsign.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("%w: InRelease is not clearsigned", remote.ErrUpstream)
		}
		if keys != nil {
			if _, err := block.VerifySignature(keys, nil); err != nil {
				return nil, fmt.Errorf("%w: InRelease does not verify against the trusted keyring: %v", remote.ErrUpstream, err) //nolint:errorlint // upstream data
			}
		}
		signed = block.Plaintext
		rel, err := parseRelease(signed)
		if err != nil {
			return nil, fmt.Errorf("%w: InRelease: %v", remote.ErrUpstream, err) //nolint:errorlint // upstream data
		}
		rel.digest = in.Digest
		return rel, nil
	case !isNotFound(err):
		return nil, err
	}
	plain, err := h.cached(ctx, rp, base+"Release", ttl, exp, artifact.PutOptions{ContentType: "text/plain"})
	if err != nil {
		return nil, err
	}
	if signed, err = h.readArtifact(ctx, plain, maxRelease); err != nil {
		return nil, err
	}
	if keys != nil {
		sig, err := h.cached(ctx, rp, base+"Release.gpg", ttl, exp, artifact.PutOptions{ContentType: "application/pgp-signature"})
		if err != nil {
			return nil, err
		}
		sb, err := h.readArtifact(ctx, sig, maxRelease)
		if err != nil {
			return nil, err
		}
		if _, err := openpgp.CheckArmoredDetachedSignature(keys, bytes.NewReader(signed), bytes.NewReader(sb), nil); err != nil {
			if _, err2 := openpgp.CheckDetachedSignature(keys, bytes.NewReader(signed), bytes.NewReader(sb), nil); err2 != nil {
				return nil, fmt.Errorf("%w: Release.gpg does not verify against the trusted keyring: %v", remote.ErrUpstream, err) //nolint:errorlint // upstream data
			}
		}
	}
	rel, err := parseRelease(signed)
	if err != nil {
		return nil, fmt.Errorf("%w: Release: %v", remote.ErrUpstream, err) //nolint:errorlint // upstream data
	}
	rel.digest = plain.Digest
	return rel, nil
}

// pinned returns an index file at the SHA-256 and size a Release lists: cached (one copy per path, replaced when
// the Release changes), or fetched and checked.
func (h *handler) pinned(ctx context.Context, rp *repo.Repository, dist, file string, f indexFile) (*artifact.Artifact, error) {
	return h.cached(ctx, rp, "dists/"+dist+"/"+file, permanent, blob.Expect{Digest: "sha256:" + f.sha256, Size: f.size, MaxSize: maxIndex},
		artifact.PutOptions{ContentType: "application/octet-stream"})
}

// indexArtifact returns a file the upstream Release lists (Packages, Contents, Translation...), checked against
// its SHA-256 there. If the upstream has moved on (the file no longer matches), the Release is fetched again once.
func (h *handler) indexArtifact(ctx context.Context, rp *repo.Repository, dist, file string) (*artifact.Artifact, error) {
	for attempt := 0; ; attempt++ {
		rel, err := h.release(ctx, rp, dist, attempt > 0)
		if err != nil {
			return nil, err
		}
		f, ok := rel.sha256[file]
		if !ok {
			return nil, fmt.Errorf("%w: the upstream Release of %s does not list %s", artifact.ErrNotFound, dist, file)
		}
		a, err := h.pinned(ctx, rp, dist, file, f)
		stale := errors.Is(err, errStale) || isNotFound(err)
		if err == nil || attempt > 0 || !stale {
			return a, err
		}
	}
}

// byHash serves dir/by-hash/SHA256/<sum> from the file in dir that the current Release lists with that SHA-256:
// by-hash files are not cached under their own names, which would keep every past index.
func (h *handler) byHash(ctx context.Context, rp *repo.Repository, dist, dir, sum string) (*artifact.Artifact, error) {
	rel, err := h.release(ctx, rp, dist, false)
	if err != nil {
		return nil, err
	}
	for name, f := range rel.sha256 {
		if f.sha256 == sum && path.Dir(name) == dir {
			return h.pinned(ctx, rp, dist, name, f)
		}
	}
	return nil, fmt.Errorf("%w: the current Release of %s lists no file in %s with SHA-256 %s", artifact.ErrNotFound, dist, dir, sum)
}

// remoteDist passes an upstream dists file through: release files (verified against the trusted keyring if the
// remote has one), files listed in the Release (checked against their SHA-256), and by-hash files.
func (h *handler) remoteDist(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dist, file string) {
	ctx := r.Context()
	var a *artifact.Artifact
	var err error
	switch {
	case file == "InRelease" || file == "Release" || file == "Release.gpg":
		if _, err = h.release(ctx, rp, dist, false); err == nil {
			a, err = h.svc.Artifacts.Get(ctx, rp.ID, "dists/"+dist+"/"+file)
			if errors.Is(err, artifact.ErrNotFound) && file != "InRelease" {
				// The upstream has an InRelease, so Release and Release.gpg were not needed until now.
				a, err = h.cached(ctx, rp, "dists/"+dist+"/"+file, metadataTTL(rp), blob.Expect{Size: -1, MaxSize: maxRelease},
					artifact.PutOptions{ContentType: "text/plain"})
			}
		}
	case strings.Contains(file, "/by-hash/"):
		dir, rest, _ := strings.Cut(file, "/by-hash/")
		sum, ok := strings.CutPrefix(rest, "SHA256/")
		if !ok || !sha256RE.MatchString(sum) {
			err = fmt.Errorf("%w: %s (only SHA256 by-hash files are served)", httpx.ErrNotFound, file)
			break
		}
		a, err = h.byHash(ctx, rp, dist, dir, sum)
	default:
		a, err = h.indexArtifact(ctx, rp, dist, file)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = contentType(file)
	format.StreamArtifact(w, r, h.svc, a)
}

func contentType(file string) string {
	switch {
	case strings.HasSuffix(file, ".gz"):
		return "application/gzip"
	case strings.HasSuffix(file, ".xz"):
		return "application/x-xz"
	case strings.HasSuffix(file, ".gpg"):
		return "application/pgp-signature"
	case strings.HasSuffix(file, ".deb"):
		return "application/vnd.debian.binary-package"
	case strings.Contains(file, "by-hash"), strings.HasSuffix(file, ".zst"), strings.HasSuffix(file, ".bz2"):
		return "application/octet-stream"
	}
	return "text/plain; charset=utf-8"
}

// remotePool returns a pool file from the upstream. A file a cached upstream Packages file lists is checked
// against its SHA-256 and size there, so a bad download is never kept, and cached for good. One that no cached
// Packages file lists (fetched directly) cannot be checked: it is cached for the metadata TTL only, marked
// unverified, and checked once a Packages file lists it.
func (h *handler) remotePool(ctx context.Context, rp *repo.Repository, p string) (*artifact.Artifact, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err == nil && !unverified(a) {
		return a, nil
	}
	opts := artifact.PutOptions{ContentType: contentType(p)}
	exp := blob.Expect{Size: -1, MaxSize: maxPool}
	ttl := permanent
	idx, err := h.poolIndex(ctx, rp)
	if err != nil {
		return nil, err
	}
	if e, ok := idx.files[p]; ok {
		exp.Digest, exp.Size = "sha256:"+e.sha256, e.size
		if e.name != "" {
			opts.Package = &artifact.Package{PURL: purlOf(paragraph{{"Package", e.name}, {"Version", e.version},
				{"Architecture", e.arch}, {"Source", e.source}}, distroOf(rp))}
		}
	} else {
		ttl, opts.Metadata = metadataTTL(rp), []byte(`{"unverified":true}`)
		if pkg, _, arch, ok := splitDebName(p[strings.LastIndex(p, "/")+1:]); ok {
			// The file name has no epoch, so the purl names no version.
			opts.Package = &artifact.Package{PURL: purlOf(paragraph{{"Package", pkg}, {"Architecture", arch}}, distroOf(rp))}
		}
	}
	a, err = h.cached(ctx, rp, p, ttl, exp, opts)
	if err == nil && opts.Package != nil && h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return a, err
}

// poolEntry is what an upstream Packages file says about a pool file.
type poolEntry struct {
	sha256                      string
	size                        int64
	name, version, arch, source string
}

// poolIdx maps a remote's pool files to their Packages entries, from the Packages files it has cached.
type poolIdx struct {
	key   string
	files map[string]poolEntry
}

var packagesPathRE = regexp.MustCompile(`^dists/[^/]+/(.+/)?binary-[^/]+/Packages(\.gz|\.xz|\.zst)?$`)

// poolIndex returns the remote's pool index, rebuilt (once at a time) when its cached Packages files change.
func (h *handler) poolIndex(ctx context.Context, rp *repo.Repository) (*poolIdx, error) {
	var files []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, rp.ID, "dists/", after, 1000)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			if packagesPathRE.MatchString(a.Path) {
				files = append(files, a)
			}
		}
		if len(page) < 1000 {
			break
		}
		after = page[len(page)-1].Path
	}
	sum := sha256.New()
	for _, a := range files {
		fmt.Fprintf(sum, "%s %s\n", a.Path, a.Digest)
	}
	key := hex.EncodeToString(sum.Sum(nil))
	h.mu.Lock()
	idx := h.pools[rp.ID]
	h.mu.Unlock()
	if idx != nil && idx.key == key {
		return idx, nil
	}
	ctx = context.WithoutCancel(ctx) // the build is shared: one caller giving up must not fail the others
	v, err, _ := h.building.Do("pool\x00"+strconv.FormatInt(rp.ID, 10)+"\x00"+key, func() (any, error) {
		idx := &poolIdx{key: key, files: map[string]poolEntry{}}
		for _, a := range files {
			err := h.readPackages(ctx, a, path.Ext(a.Path), func(st paragraph) error {
				file, sum := st.get("Filename"), strings.ToLower(st.get("SHA256"))
				size, err := strconv.ParseInt(st.get("Size"), 10, 64)
				if _, seen := idx.files[file]; seen || file == "" || !sha256RE.MatchString(sum) || err != nil || size < 0 {
					return nil
				}
				e := poolEntry{sha256: sum, size: size}
				if n, v, ar := st.get("Package"), st.get("Version"), st.get("Architecture"); packageRE.MatchString(n) && versionRE.MatchString(v) && archRE.MatchString(ar) {
					e.name, e.version, e.arch, e.source = n, v, ar, st.get("Source")
				}
				idx.files[file] = e
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, a.Path, err) //nolint:errorlint // upstream data
			}
		}
		h.mu.Lock()
		h.pools[rp.ID] = idx
		h.mu.Unlock()
		return idx, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*poolIdx), nil
}

// splitDebName splits a pool file name (<package>_<version>_<arch>.deb, the version without its epoch and
// possibly %-escaped) into its parts.
func splitDebName(file string) (pkg, version, arch string, ok bool) {
	base, ok := strings.CutSuffix(file, ".deb")
	if !ok {
		return "", "", "", false
	}
	parts := strings.Split(base, "_")
	if len(parts) != 3 {
		return "", "", "", false
	}
	v, err := url.PathUnescape(parts[1])
	if err != nil || !packageRE.MatchString(parts[0]) || !versionRE.MatchString(v) || !archRE.MatchString(parts[2]) {
		return "", "", "", false
	}
	return parts[0], v, parts[2], true
}

// trusted stores (PUT) or removes (DELETE) a remote's trusted keyring: the keys its upstream's release files must
// be signed with. Managing the remote is needed.
func (h *handler) trusted(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if rp.Kind != repo.Remote {
		h.fail(w, fmt.Errorf("%w: only remote repositories have a trusted keyring", httpx.ErrMethod))
		return
	}
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to manage the repository", auth.ErrUnauthenticated))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Manage); err != nil {
		h.fail(w, err)
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.svc.Artifacts.Delete(ctx, rp.ID, trustedPath); err != nil {
			h.fail(w, err)
			return
		}
		h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+trustedPath, true, nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxKeyring+1))
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(b) > maxKeyring {
		h.fail(w, fmt.Errorf("%w: the keyring is larger than 1 MiB", httpx.ErrBadRequest))
		return
	}
	if _, err := readKeyring(b); err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	if _, err := h.svc.Artifacts.Put(ctx, rp.ID, trustedPath, upl, artifact.PutOptions{ContentType: "application/pgp-keys",
		Overwrite: true, UploadedBy: h.svc.Auth.Actor(r)}); err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+trustedPath, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// unverified reports whether a pool file was cached without a Packages file to check it against. The metadata is
// parsed, as the database stores it as jsonb and gives it back reformatted.
func unverified(a *artifact.Artifact) bool {
	var m struct {
		Unverified bool `json:"unverified"`
	}
	return json.Unmarshal(a.Metadata, &m) == nil && m.Unverified
}
