// SPDX-License-Identifier: Apache-2.0

// Package maven is the Maven repository format, used by Maven, Gradle, sbt and every other client of the Maven
// repository layout, with local, remote (a caching proxy of Maven Central, the Gradle Plugin Portal or any Maven
// repository) and virtual repositories. Clients use https://<host>/maven/<repo>/ as the repository URL:
//
//	GET|HEAD /maven/<repo>/<group path>/<artifactId>/<version>/<file>   download (remote: fetch once, then cache)
//	GET|HEAD /maven/<repo>/<group path>/<artifactId>/maven-metadata.xml   versions, generated from what is stored
//	GET|HEAD /maven/<repo>/.../<version>-SNAPSHOT/maven-metadata.xml      a snapshot's builds, generated
//	GET|HEAD /maven/<repo>/<any path>.md5|.sha1|.sha256|.sha512           checksums, computed from what is served
//	PUT      /maven/<repo>/<path>                                         deploy (local, or virtual with a default deploy target)
//	DELETE   /maven/<repo>/<path>                                         delete a file (local)
//
// Files are stored at their path in the repository. Checksum files are not stored: they are computed from the
// content they describe, so they always match it. maven-metadata.xml of an artifact and of a snapshot version is
// generated from the files present, so concurrent deploys never lose a version and deleting a version removes it
// from the metadata; an uploaded maven-metadata.xml is kept only where nothing is generated (a plugin group's).
package maven

import (
	"context"
	"crypto/md5"  //nolint:gosec // Maven clients still ask for MD5 checksums; nothing here relies on it for security.
	"crypto/sha1" //nolint:gosec // as above: SHA-1 is the checksum every Maven client verifies.
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"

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
const Name = "maven"

// metadataFile is the name of Maven repository metadata.
const metadataFile = "maven-metadata.xml"

// prefixesFile lists the path prefixes a repository holds. Maven 3.10 and later (Maven Resolver 2) fetch it and ask
// that repository for nothing outside it; Maven Central and other upstreams publish one, which a remote serves.
const prefixesFile = ".meta/prefixes.txt"

// virtualServes reports whether a virtual repository serves p (without its checksum extension) from its members.
// It does not serve a prefix file: a member's list covers that member only, so the first member's would make clients
// refuse everything the others hold. Without one, clients ask the virtual repository for every path.
func virtualServes(p string) bool { return p != prefixesFile }

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// Version policies of local repositories (repo.LocalConfig.VersionPolicy).
const (
	PolicyReleases  = "releases"
	PolicySnapshots = "snapshots"
)

// checksumTypes are the checksum files clients ask for, by suffix.
var checksumTypes = map[string]func() hash.Hash{
	"md5":    md5.New,
	"sha1":   sha1.New,
	"sha256": nil, // the content digest
	"sha512": sha512.New,
}

// timestampRE matches the build part of a timestamped snapshot file: 20260101.120000-3.
var timestampRE = regexp.MustCompile(`^(\d{8}\.\d{6})-(\d+)`)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Repository metadata is not a version: cleanup rules never delete it.
	cleanup.RegisterProtector(Name, protectMetadata)
	// A local repository may accept releases only or snapshots only (local.versionPolicy).
	repo.RegisterFeatures(Name, repo.FeatureVersionPolicy)
}

type handler struct {
	svc *format.Services
}

// coords are the Maven coordinates of a file in the repository layout.
type coords struct {
	Group, Artifact string
	// Version is the version folder: 1.0, or 1.0-SNAPSHOT.
	Version string
	// FileVersion is the version in the file name: the folder's, or a snapshot build such as 1.0-20260101.120000-3.
	FileVersion string
	// Classifier and Extension follow the version in the file name: -sources.jar, .pom, .tar.gz, .jar.asc.
	Classifier, Extension string
}

// snapshot reports whether the version is a snapshot.
func (c coords) snapshot() bool { return isSnapshot(c.Version) }

// dir is the artifact's folder, group path and artifactId.
func (c coords) dir() string { return strings.ReplaceAll(c.Group, ".", "/") + "/" + c.Artifact }

// purl is the package URL of the file's version: a snapshot build has its own, so cleanup can keep the newest builds.
func (c coords) purl() string {
	return packageurl.NewPackageURL("maven", c.Group, c.Artifact, c.FileVersion, nil, "").ToString()
}

func isSnapshot(version string) bool { return strings.HasSuffix(version, "-SNAPSHOT") }

// parseFile reads the coordinates of a file path: <group path>/<artifactId>/<version>/<artifactId>-<version>...
func parseFile(p string) (coords, bool) {
	segs := strings.Split(p, "/")
	n := len(segs)
	if n < 4 {
		return coords{}, false
	}
	c := coords{Group: strings.Join(segs[:n-3], "."), Artifact: segs[n-3], Version: segs[n-2]}
	rest, ok := strings.CutPrefix(segs[n-1], c.Artifact+"-")
	if !ok || c.Version == "" {
		return coords{}, false
	}
	switch {
	case strings.HasPrefix(rest, c.Version):
		c.FileVersion, rest = c.Version, rest[len(c.Version):]
	case c.snapshot():
		base := strings.TrimSuffix(c.Version, "SNAPSHOT")
		after, ok := strings.CutPrefix(rest, base)
		m := timestampRE.FindString(after)
		if !ok || m == "" {
			return coords{}, false
		}
		c.FileVersion, rest = base+m, after[len(m):]
	default:
		return coords{}, false
	}
	switch {
	case strings.HasPrefix(rest, "-"):
		i := strings.IndexByte(rest, '.')
		if i < 2 {
			return coords{}, false
		}
		c.Classifier, c.Extension = rest[1:i], rest[i+1:]
	case strings.HasPrefix(rest, "."):
		c.Extension = rest[1:]
	default:
		return coords{}, false
	}
	if c.Extension == "" {
		return coords{}, false
	}
	return c, true
}

// build returns the timestamp and build number of a timestamped snapshot file version.
func (c coords) build() (string, int, bool) {
	if c.FileVersion == c.Version || !c.snapshot() {
		return "", 0, false
	}
	m := timestampRE.FindStringSubmatch(c.FileVersion[len(c.Version)-len("SNAPSHOT"):])
	if m == nil {
		return "", 0, false
	}
	n := 0
	for _, d := range m[2] {
		n = n*10 + int(d-'0')
		if n > 1<<30 {
			return "", 0, false
		}
	}
	return m[1], n, true
}

// immutable reports whether a file never changes once published: the files of a release and snapshot builds.
// Metadata, non-unique snapshot files (artifact-1.0-SNAPSHOT.jar) and files outside the layout, such as
// archetype-catalog.xml, may change.
func immutable(p string) bool {
	c, ok := parseFile(p)
	return ok && (!c.snapshot() || c.FileVersion != c.Version)
}

// splitChecksum splits a checksum file path into the path it describes and the checksum type.
func splitChecksum(p string) (string, string, bool) {
	i := strings.LastIndexByte(p, '.')
	if i < 0 {
		return p, "", false
	}
	if _, ok := checksumTypes[p[i+1:]]; !ok {
		return p, "", false
	}
	return p[:i], p[i+1:], true
}

// contentType is the media type a file is served with.
func contentType(p string) string {
	switch ext := path.Ext(p); ext {
	case ".pom", ".xml":
		return "application/xml"
	case ".jar", ".war", ".ear", ".aar":
		return "application/java-archive"
	case ".module", ".json":
		return "application/json"
	case ".asc":
		return "application/pgp-signature"
	default:
		return "application/octet-stream"
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	repoName, p, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	rp, err := h.svc.Repos.Get(r.Context(), repoName)
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, repoName)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if err := artifact.ValidatePath(p); err != nil {
		h.fail(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.get(w, r, rp, p)
	case http.MethodPut:
		h.put(w, r, rp, p)
	case http.MethodDelete:
		h.delete(w, r, rp, p)
	default:
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
	}
}

func (h *handler) get(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	base, sumType, isSum := splitChecksum(p)
	if err := h.svc.Auth.Authorize(r, rp, base, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Virtual && !virtualServes(base) {
		h.fail(w, fmt.Errorf("%w: %s is not served by virtual repositories", artifact.ErrNotFound, p))
		return
	}
	if path.Base(base) == metadataFile {
		body, err := h.metadata(r, rp, path.Dir(base), 0, false)
		if err != nil {
			h.fail(w, err)
			return
		}
		if isSum {
			writeText(w, r, checksumOf(sumType, body))
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		if r.Method != http.MethodHead {
			_, _ = w.Write(body) // #nosec G705 -- served as application/xml, never as HTML
		}
		return
	}
	a, err := h.resolve(r, rp, base, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if isSum {
		sums, err := h.sums(r.Context(), a)
		if err != nil {
			h.fail(w, err)
			return
		}
		writeText(w, r, sums[sumType])
		return
	}
	format.ServeArtifact(w, r, h.svc, rp, a)
}

func writeText(w http.ResponseWriter, r *http.Request, s string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	w.Header().Set("Content-Length", fmt.Sprint(len(s)))
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, s) // #nosec G705 -- a hex checksum, served as text/plain
	}
}

func checksumOf(sumType string, b []byte) string {
	if sumType == "sha256" {
		return hex.EncodeToString(sha256Sum(b))
	}
	hh := checksumTypes[sumType]()
	hh.Write(b)
	return hex.EncodeToString(hh.Sum(nil))
}

// fileSums are the checksums of a stored file, kept in its metadata.
type fileSums struct {
	MD5    string `json:"md5,omitempty"`
	SHA1   string `json:"sha1,omitempty"`
	SHA512 string `json:"sha512,omitempty"`
}

// sums returns the checksums of an artifact by type. Files cached before their checksums were recorded are read
// once and the checksums stored, except at a replica (format.Services.Recordable), which reads them each time.
func (h *handler) sums(ctx context.Context, a *artifact.Artifact) (map[string]string, error) {
	var fs fileSums
	var meta map[string]json.RawMessage
	if len(a.Metadata) > 0 {
		_ = json.Unmarshal(a.Metadata, &fs)
		_ = json.Unmarshal(a.Metadata, &meta)
	}
	if fs.MD5 == "" || fs.SHA1 == "" || fs.SHA512 == "" {
		rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
		if err != nil {
			return nil, err
		}
		hs := newHashes()
		_, err = io.Copy(hs, rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		fs = hs.sums()
		if meta == nil {
			meta = map[string]json.RawMessage{}
		}
		meta["md5"], _ = json.Marshal(fs.MD5)
		meta["sha1"], _ = json.Marshal(fs.SHA1)
		meta["sha512"], _ = json.Marshal(fs.SHA512)
		if b, err := json.Marshal(meta); err == nil && h.svc.Recordable(ctx, a) {
			if _, err := h.svc.Artifacts.SetMetadata(ctx, a.RepositoryID, a.Path, a.Digest, b); err != nil {
				h.svc.Log.Debug("could not record checksums", "path", a.Path, "err", err)
			}
		}
	}
	return map[string]string{"md5": fs.MD5, "sha1": fs.SHA1, "sha256": strings.TrimPrefix(a.Digest, "sha256:"),
		"sha512": fs.SHA512}, nil
}

// hashes computes the checksums Maven clients use while content streams through it.
type hashes struct{ md5, sha1, sha512 hash.Hash }

func newHashes() *hashes { return &hashes{md5.New(), sha1.New(), sha512.New()} } //nolint:gosec // see imports

func (hs *hashes) Write(b []byte) (int, error) {
	hs.md5.Write(b)
	hs.sha1.Write(b)
	hs.sha512.Write(b)
	return len(b), nil
}

func (hs *hashes) sums() fileSums {
	return fileSums{MD5: hex.EncodeToString(hs.md5.Sum(nil)), SHA1: hex.EncodeToString(hs.sha1.Sum(nil)),
		SHA512: hex.EncodeToString(hs.sha512.Sum(nil))}
}

// resolve finds the file at p, fetching it from the upstream for remote repositories. Members of a virtual
// repository the caller may not read are skipped. When localOnly is set, remote members are skipped too: the
// artifact is hosted in a local member, so an upstream must not serve versions of it (dependency confusion).
func (h *handler) resolve(r *http.Request, rp *repo.Repository, p string, depth int, localOnly bool) (*artifact.Artifact, error) {
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(r.Context(), rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteFile(r.Context(), rp, p)
	case repo.Virtual:
		members, err := h.members(r, rp, p, depth)
		if err != nil {
			return nil, err
		}
		if c, ok := parseFile(p); ok && !localOnly {
			if localOnly, err = h.hostedLocally(r, h.allMembers(r.Context(), rp), c.dir(), depth+1); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, m := range members {
			a, err := h.resolve(r, m, p, depth+1, localOnly)
			if err == nil {
				return a, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// members returns the members of a virtual repository the caller may read p in.
func (h *handler) members(r *http.Request, rp *repo.Repository, p string, depth int) ([]*repo.Repository, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		m, err := h.svc.Repos.Get(r.Context(), name)
		if err != nil || m.Format != Name {
			continue
		}
		if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// hostedLocally reports whether a local repository among the members (or nested in a virtual member) holds a
// version of the artifact in dir. It looks at every member, whatever the caller may read: it reveals nothing, and
// remote versions must stay hidden from callers who cannot see the local ones too.
func (h *handler) hostedLocally(r *http.Request, members []*repo.Repository, dir string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			vs, err := h.localVersions(r.Context(), m, dir, 1, nil)
			if err != nil {
				return false, err
			}
			if len(vs) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth >= maxVirtualDepth {
				continue
			}
			if ok, err := h.hostedLocally(r, h.allMembers(r.Context(), m), dir, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// allMembers returns the Maven members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	httpx.Error(w, h.svc.Log, err)
}

// protectMetadata keeps repository metadata whatever the cleanup rules say: it is not a version.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if path.Base(it.Path) == metadataFile {
			out[it.ID] = "repositoryMetadata"
		}
	}
	return out, nil
}
