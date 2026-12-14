// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- podspecs give SHA-1 checksums; they are checked, not relied on for signing
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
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
	maxDoc             = 64 << 20
	maxArchive         = 2 << 30
	// permanent marks cached documents that never change (a version's podspec).
	permanent time.Duration = -1
)

// defaultFileHosts are where the CocoaPods CDN redirects podspecs and where GitHub serves source tarballs, for
// remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{
	"cdn.cocoapods.org": {"cdn.jsdelivr.net", "github.com", "codeload.github.com"},
}

func fileHosts(rp *repo.Repository) []string {
	if len(rp.Remote.FileHosts) > 0 {
		return rp.Remote.FileHosts
	}
	if u, err := url.Parse(rp.Remote.URL); err == nil {
		return defaultFileHosts[u.Host]
	}
	return nil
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

func upstreamURL(rp *repo.Repository, p string) string {
	return strings.TrimSuffix(rp.Remote.URL, "/") + "/" + p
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

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// cachedDoc returns an upstream file cached at p: kept for ttl (or for good), fetched once across the cluster when
// missing or older, served from cache when the upstream is unreachable. A file check refuses never replaces the
// cached one, and a cached copy that fails the check counts as missing.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link string, ttl time.Duration, check func([]byte) error) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if a != nil {
		if b, err := h.read(ctx, a, maxDoc); err != nil {
			return nil, err
		} else if check(b) != nil {
			a = nil
		}
	}
	fresh := func(a *artifact.Artifact) bool { return ttl == permanent || time.Since(a.UpdatedAt) < ttl }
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
			u, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxDoc})
			if err != nil {
				return err
			}
			defer u.Discard(ctx)
			rc, err := u.Open(ctx)
			if err != nil {
				return err
			}
			b, err := io.ReadAll(io.LimitReader(rc, maxDoc))
			_ = rc.Close()
			if err != nil {
				return err
			}
			if err := check(b); err != nil {
				return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
			}
			_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "text/plain; charset=utf-8", Overwrite: true})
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
	return h.read(ctx, a, maxDoc)
}

// listLines returns the non-empty lines of an upstream list; an HTML page is not a list.
func listLines(b []byte) ([]string, error) {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("<")) {
		return nil, errors.New("an HTML page, not a list")
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

// checkShard accepts a shard's version list: at least one line, each a pod name of that shard and its versions
// (Name/1.0.0/1.1.0). The trunk lists some names no client can install (with spaces, or starting with "!"); they
// pass here and are skipped when the list is read.
func checkShard(sh string) func([]byte) error {
	return func(b []byte) error {
		lines, err := listLines(b)
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			return errors.New("an empty version list")
		}
		for _, line := range lines {
			parts := strings.Split(line, "/")
			if len(parts) < 2 || parts[0] == "" || shard(parts[0]) != sh || strings.ContainsAny(line, "<>") {
				return fmt.Errorf("an unexpected line %q", line)
			}
			for _, v := range parts[1:] {
				if v == "" {
					return fmt.Errorf("an unexpected line %q", line)
				}
			}
		}
		return nil
	}
}

// checkAllPods accepts all_pods.txt: at least one line, each a pod name.
func checkAllPods(b []byte) error {
	lines, err := listLines(b)
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		return errors.New("an empty pod list")
	}
	for _, line := range lines {
		if strings.ContainsAny(line, "/<>") {
			return fmt.Errorf("an unexpected line %q", line)
		}
	}
	return nil
}

// checkDeprecated accepts deprecated_podspecs.txt (which may be empty): each line a podspec's path.
func checkDeprecated(b []byte) error {
	lines, err := listLines(b)
	if err != nil {
		return err
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "Specs/") || !strings.HasSuffix(line, ".podspec.json") || strings.Count(line, "/") != 6 ||
			strings.ContainsAny(line, "<>") {
			return fmt.Errorf("an unexpected line %q", line)
		}
	}
	return nil
}

// remoteVersions returns the pods of a shard and their versions, as an upstream lists them, without the pods the
// remote excludes.
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository, sh string) (map[string][]string, error) {
	file := "all_pods_versions_" + sh[:1] + "_" + sh[1:2] + "_" + sh[2:] + ".txt"
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+file, upstreamURL(rp, file), metadataTTL(rp), checkShard(sh))
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		parts := strings.Split(strings.TrimSpace(sc.Text()), "/")
		if len(parts) < 2 || !nameRE.MatchString(parts[0]) || shard(parts[0]) != sh || !allowed(rp.Remote, parts[0]) {
			continue
		}
		for _, v := range parts[1:] {
			if versionRE.MatchString(v) {
				out[parts[0]] = append(out[parts[0]], v)
			}
		}
	}
	return out, sc.Err()
}

// remotePodspec returns an upstream's podspec of a version. A podspec is kept for good, except one the upstream's
// deprecated_podspecs.txt lists: the trunk marks a pod deprecated in its podspecs, so those are fetched again
// after the metadata TTL.
func (h *handler) remotePodspec(ctx context.Context, rp *repo.Repository, name, version string) (json.RawMessage, error) {
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	sh := shard(name)
	p := "Specs/" + sh[:1] + "/" + sh[1:2] + "/" + sh[2:] + "/" + name + "/" + version + "/" + name + ".podspec.json"
	ttl := permanent
	if dep, err := h.remoteText(ctx, rp, "deprecated_podspecs.txt"); err == nil && hasLine(dep, p) {
		ttl = metadataTTL(rp)
	}
	return h.cachedDoc(ctx, rp, dirMeta+"/"+p, upstreamURL(rp, p), ttl, func(b []byte) error {
		return checkPodspec(b, name, version)
	})
}

// hasLine reports whether one of b's lines is line.
func hasLine(b []byte, line string) bool {
	for len(b) > 0 {
		var l []byte
		l, b, _ = bytes.Cut(b, []byte("\n"))
		if string(bytes.TrimSpace(l)) == line {
			return true
		}
	}
	return false
}

// remoteText returns one of an upstream's plain lists (all_pods.txt, deprecated_podspecs.txt).
func (h *handler) remoteText(ctx context.Context, rp *repo.Repository, file string) ([]byte, error) {
	check := checkAllPods
	if file == "deprecated_podspecs.txt" {
		check = checkDeprecated
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+file, upstreamURL(rp, file), metadataTTL(rp), check)
	if isNotFound(err) {
		return nil, nil
	}
	return b, err
}

// githubSource returns the GitHub tarball a podspec's source can be fetched as: a git repository on github.com at
// a tag or commit, without submodules. Other git sources (other hosts, a branch, submodules) are left to the
// client.
func githubSource(spec []byte) (string, bool) {
	var s struct {
		Source struct {
			Git        string `json:"git"`
			Tag        string `json:"tag"`
			Commit     string `json:"commit"`
			Branch     string `json:"branch"`
			Submodules bool   `json:"submodules"`
		} `json:"source"`
	}
	if json.Unmarshal(spec, &s) != nil || s.Source.Submodules || s.Source.Branch != "" {
		return "", false
	}
	ref := s.Source.Commit
	if ref == "" {
		ref = s.Source.Tag
	}
	u, err := url.Parse(s.Source.Git)
	if err != nil || ref == "" || strings.ContainsAny(ref, "/\\?#") || u.Scheme != "https" || u.Host != "github.com" {
		return "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 {
		return "", false
	}
	owner, name := parts[0], strings.TrimSuffix(parts[1], ".git")
	if !githubNameRE.MatchString(owner) || !githubNameRE.MatchString(name) || owner == "." || owner == ".." ||
		name == "." || name == ".." {
		return "", false
	}
	return "https://codeload.github.com/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/tar.gz/" + url.PathEscape(ref), true
}

// githubNameRE matches the characters a GitHub owner or repository name can have.
var githubNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// remoteArchiveName is the file name a remote's cached tarball is served and stored as; its path is also what read
// permissions are checked on for a remote version.
func remoteArchiveName(name, version string) string { return name + "-" + version + ".tar.gz" }

// remoteSource is a remote pod version's source that the server fetches, keeps and serves in its place.
type remoteSource struct {
	link string // where it is fetched from
	file string // the name it is stored and served as
	// upstreamHost is true when link is on the upstream's host: fetched with the remote's credentials.
	upstreamHost bool
	// hostAllowed is true when link's host is the upstream's or one remote.fileHosts lists.
	hostAllowed  bool
	sha256, sha1 string
	// keep are the source keys served along with the server's URL (type, flatten and checksums).
	keep map[string]json.RawMessage
}

// archiveExts are the archive types the server caches, by CocoaPods' type names and file endings.
var archiveExts = map[string]string{"zip": ".zip", "tgz": ".tar.gz", "tar.gz": ".tar.gz"}

// sourceOf returns how a remote serves a podspec's source, if it can: a git repository on GitHub at a tag or commit
// (as GitHub's tarball), or an http(s) archive (zip or tar.gz, without request headers). An http archive on another
// host than the upstream's must be https. Other sources (other git hosts, svn, hg, other archive types) are left
// to the client.
func sourceOf(rp *repo.Repository, name, version string, spec []byte) (remoteSource, bool) {
	base, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return remoteSource{}, false
	}
	hostOK := func(u *url.URL) (upstream, ok bool) {
		if u.Host == base.Host {
			return true, true
		}
		return false, slices.Contains(fileHosts(rp), u.Host)
	}
	if link, ok := githubSource(spec); ok {
		u, err := url.Parse(link)
		if err != nil {
			return remoteSource{}, false // the client fetches the source itself
		}
		up, allowed := hostOK(u)
		return remoteSource{link: link, file: remoteArchiveName(name, version), upstreamHost: up, hostAllowed: allowed}, true
	}
	var doc struct {
		Source map[string]json.RawMessage `json:"source"`
	}
	if json.Unmarshal(spec, &doc) != nil || doc.Source == nil || doc.Source["headers"] != nil {
		return remoteSource{}, false
	}
	str := func(k string) string {
		var v string
		_ = json.Unmarshal(doc.Source[k], &v)
		return v
	}
	u, err := url.Parse(str("http"))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return remoteSource{}, false
	}
	ext := archiveExts[str("type")]
	if str("type") == "" {
		for _, e := range []string{".zip", ".tar.gz", ".tgz"} {
			if strings.HasSuffix(strings.ToLower(u.Path), e) {
				ext = archiveExts[strings.TrimPrefix(e, ".")]
			}
		}
	}
	if ext == "" {
		return remoteSource{}, false
	}
	up, allowed := hostOK(u)
	if up {
		u.Scheme = base.Scheme
	} else if u.Scheme != "https" {
		return remoteSource{}, false // never fetched over plain http from another host
	}
	src := remoteSource{link: u.String(), file: name + "-" + version + ext, upstreamHost: up, hostAllowed: allowed,
		sha256: strings.ToLower(str("sha256")), sha1: strings.ToLower(str("sha1")), keep: map[string]json.RawMessage{}}
	for _, k := range []string{"type", "flatten", "sha256", "sha1"} {
		if v, ok := doc.Source[k]; ok {
			src.keep[k] = v
		}
	}
	return src, true
}

// servedSource returns where a remote serves a version's source from, if the server serves it: a source it can
// fetch from an allowed host, or whose archive it already holds.
func (h *handler) servedSource(ctx context.Context, rp *repo.Repository, name, version string, spec []byte) (remoteSource, bool) {
	src, ok := sourceOf(rp, name, version, spec)
	if !ok {
		return src, false
	}
	if !src.hostAllowed {
		if _, err := h.svc.Artifacts.Get(ctx, rp.ID, name+"/"+version+"/"+src.file); err != nil {
			return src, false
		}
	}
	return src, true
}

// remoteArchive returns a remote pod version's source archive, file as servedSource names it: fetched once (with
// the remote's credentials only from the upstream's own host), its checksums checked when the podspec gives them,
// and kept.
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, name, version, file string) (*artifact.Artifact, error) {
	p := name + "/" + version + "/" + file
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	spec, err := h.remotePodspec(ctx, rp, name, version)
	if err != nil {
		return nil, err
	}
	src, ok := sourceOf(rp, name, version, spec)
	if !ok || src.file != file || !src.hostAllowed {
		return nil, fmt.Errorf("%w: %s %s has no source the server fetches as %s", artifact.ErrNotFound, name, version, file)
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up := remote.Upstream{Label: rp.Name, Timeout: rp.Remote.Timeout.Std(), RateLimitWait: rp.Remote.RateLimitWait.Std(), RedirectHosts: fileHosts(rp)} // no credentials
	if src.upstreamHost {
		if up, err = h.upstream(rp); err != nil {
			return nil, err
		}
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		dl, _, err := h.svc.Fetcher.Download(ctx, up, src.link, blob.Expect{Size: -1, MaxSize: maxArchive})
		if err != nil {
			return err
		}
		defer dl.Discard(ctx)
		if err := checkSums(ctx, dl, src.sha256, src.sha1); err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, dl, artifact.PutOptions{ContentType: contentTypeOf(file),
			Package: &artifact.Package{PURL: "pkg:cocoapods/" + name + "@" + version}}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", dl.Digest, "size", dl.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// checkSums checks a download against the SHA-256 and SHA-1 a podspec gives (either may be empty).
func checkSums(ctx context.Context, u *blob.Upload, sha256Hex, sha1Hex string) error {
	if sha256Hex != "" && "sha256:"+sha256Hex != u.Digest {
		return fmt.Errorf("SHA-256 %s, the podspec gives %s", strings.TrimPrefix(u.Digest, "sha256:"), sha256Hex)
	}
	if sha1Hex == "" {
		return nil
	}
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	hs := sha1.New() // #nosec G401 -- a checksum the podspec gives, checked; not relied on for signing
	if _, err := io.Copy(hs, rc); err != nil {
		return err
	}
	if got := hex.EncodeToString(hs.Sum(nil)); got != sha1Hex {
		return fmt.Errorf("SHA-1 %s, the podspec gives %s", got, sha1Hex)
	}
	return nil
}
