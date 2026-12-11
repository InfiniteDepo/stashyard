// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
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
	up := remote.Upstream{Username: cfg.Username, Timeout: cfg.Timeout.Std(), RedirectHosts: fileHosts(rp)}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.Box().Open(sealed); err != nil {
			return up, fmt.Errorf("decrypt upstream password for %s: %w", rp.Name, err)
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
		if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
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

// checkList accepts a text file of lines starting with a pod name (a shard's versions, all_pods.txt) or a path
// (deprecated_podspecs.txt); an HTML error page is not one.
func checkList(b []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("<")) {
		return errors.New("an HTML page, not a list")
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		first, _, _ := strings.Cut(line, "/")
		if first != "Specs" && !nameRE.MatchString(first) {
			return fmt.Errorf("an unexpected line %q", line)
		}
	}
	return sc.Err()
}

// remoteVersions returns the pods of a shard and their versions, as an upstream lists them, without the pods the
// remote excludes.
func (h *handler) remoteVersions(ctx context.Context, rp *repo.Repository, sh string) (map[string][]string, error) {
	file := "all_pods_versions_" + sh[:1] + "_" + sh[1:2] + "_" + sh[2:] + ".txt"
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+file, upstreamURL(rp, file), metadataTTL(rp), checkList)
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

// remotePodspec returns an upstream's podspec of a version (a version's podspec never changes, so kept for good).
func (h *handler) remotePodspec(ctx context.Context, rp *repo.Repository, name, version string) (json.RawMessage, error) {
	if !allowed(rp.Remote, name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, name)
	}
	sh := shard(name)
	p := "Specs/" + sh[:1] + "/" + sh[1:2] + "/" + sh[2:] + "/" + name + "/" + version + "/" + name + ".podspec.json"
	return h.cachedDoc(ctx, rp, dirMeta+"/"+p, upstreamURL(rp, p), permanent, func(b []byte) error {
		return checkPodspec(b, name, version)
	})
}

// remoteText returns one of an upstream's plain lists (all_pods.txt, deprecated_podspecs.txt).
func (h *handler) remoteText(ctx context.Context, rp *repo.Repository, file string) ([]byte, error) {
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+file, upstreamURL(rp, file), metadataTTL(rp), checkList)
	if isNotFound(err) {
		return nil, nil
	}
	return b, err
}

// githubSource returns the GitHub tarball a podspec's source can be fetched as: a git repository on github.com at
// a tag or commit, without submodules. Other sources (other hosts, a branch, submodules, http archives, svn, hg)
// are left to the client.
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
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return "https://codeload.github.com/" + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git") + "/tar.gz/" + url.PathEscape(ref), true
}

// remoteArchiveName is the file name a remote's cached source tarball is served and stored as.
func remoteArchiveName(name, version string) string { return name + "-" + version + ".tar.gz" }

// remoteArchive returns a remote pod version's source tarball, fetched once from GitHub (without the remote's
// credentials, over https) and kept.
func (h *handler) remoteArchive(ctx context.Context, rp *repo.Repository, name, version string) (*artifact.Artifact, error) {
	p := name + "/" + version + "/" + remoteArchiveName(name, version)
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	spec, err := h.remotePodspec(ctx, rp, name, version)
	if err != nil {
		return nil, err
	}
	link, ok := githubSource(spec)
	if !ok {
		return nil, fmt.Errorf("%w: %s %s has no source the server can cache", artifact.ErrNotFound, name, version)
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	u, _ := url.Parse(link)
	if !slices.Contains(fileHosts(rp), u.Host) {
		return nil, fmt.Errorf("%w: sources on %s are not fetched (remote.fileHosts)", remote.ErrUpstream, u.Host)
	}
	up := remote.Upstream{Timeout: rp.Remote.Timeout.Std(), RedirectHosts: fileHosts(rp)} // no credentials
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		dl, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxArchive})
		if err != nil {
			return err
		}
		defer dl.Discard(ctx)
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, dl, artifact.PutOptions{ContentType: "application/gzip",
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
