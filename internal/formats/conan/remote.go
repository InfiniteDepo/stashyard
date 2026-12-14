// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"context"
	"crypto/md5" //nolint:gosec // see checkManifest
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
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
	maxDoc             = 16 << 20
	// permanent marks cached documents that never change (a revision's file list).
	permanent time.Duration = -1
)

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

// apiURL is an upstream API URL, from a path below v2/conans/.
func apiURL(rp *repo.Repository, api string) string {
	return strings.TrimSuffix(rp.Remote.URL, "/") + "/v2/conans/" + api
}

func allowed(cfg *repo.RemoteConfig, p string) bool {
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

// cachedDoc returns an upstream API document cached at p: kept for ttl (or for good), fetched once across the
// cluster when missing or older, served from cache when the upstream is unreachable. A document check refuses
// never replaces the cached one.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link string, ttl time.Duration, check func([]byte) error) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if a != nil {
		// A cached copy that does not pass the check counts as missing.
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
	return h.read(ctx, a, maxDoc)
}

// revisionsDoc is an upstream's revision list.
type revisionsDoc struct {
	Revisions []revision `json:"revisions"`
}

// remoteRevisions returns an upstream's revisions in v, newest first, and nothing for a reference the remote
// excludes.
func (h *handler) remoteRevisions(ctx context.Context, rp *repo.Repository, v revs) ([]revision, error) {
	if !allowed(rp.Remote, v.ref.path()+"/") {
		return nil, nil
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+v.api()+".json", apiURL(rp, v.api()), metadataTTL(rp), func(b []byte) error {
		var d revisionsDoc
		if json.Unmarshal(b, &d) != nil || d.Revisions == nil {
			return errors.New("not a revision list")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var d revisionsDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	out := d.Revisions[:0]
	for _, x := range d.Revisions {
		if revRE.MatchString(x.Revision) {
			x.t = parseTime(x.Time)
			out = append(out, x)
		}
	}
	return out, nil
}

// filesDoc is a revision's file list.
type filesDoc struct {
	Files map[string]json.RawMessage `json:"files"`
}

// remoteFiles returns the names of an upstream revision's files (a revision never changes, so kept for good).
func (h *handler) remoteFiles(ctx context.Context, rp *repo.Repository, s scope) ([]string, error) {
	if !allowed(rp.Remote, s.ref.path()+"/") {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, s.ref.path())
	}
	// A complete list (with the manifest, and a package's conaninfo.txt) never changes and is kept for good; an
	// incomplete one (an upload still in progress upstream) is kept only for the metadata TTL.
	required := []string{manifest}
	if s.pkgid != "" {
		required = append(required, "conaninfo.txt")
	}
	list := func(complete bool) func([]byte) error {
		return func(b []byte) error {
			var d filesDoc
			if json.Unmarshal(b, &d) != nil || d.Files == nil {
				return errors.New("not a file list")
			}
			for _, f := range required {
				if _, ok := d.Files[f]; complete && !ok {
					return fmt.Errorf("the list lacks %s", f)
				}
			}
			return nil
		}
	}
	link := apiURL(rp, s.api()+"/files")
	partial := dirMeta + "/" + s.api() + "/files-partial.json"
	var b []byte
	var err error
	if a, gerr := h.svc.Artifacts.Get(ctx, rp.ID, partial); gerr == nil && time.Since(a.UpdatedAt) < metadataTTL(rp) {
		b, err = h.cachedDoc(ctx, rp, partial, link, metadataTTL(rp), list(false))
	} else {
		b, err = h.cachedDoc(ctx, rp, dirMeta+"/"+s.api()+"/files.json", link, permanent, list(true))
		if err != nil && !isNotFound(err) {
			b, err = h.cachedDoc(ctx, rp, partial, link, metadataTTL(rp), list(false))
		}
	}
	if err != nil {
		return nil, err
	}
	var d filesDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	var out []string
	for name := range d.Files {
		if fileRE.MatchString(name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// remoteFile returns an upstream revision's file, fetched once across the cluster and kept (a revision's files
// never change).
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, s scope, file string) (*artifact.Artifact, error) {
	p := s.dir() + file
	if !allowed(rp.Remote, s.ref.path()+"/") {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, s.ref.path())
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	names, err := h.remoteFiles(ctx, rp, s)
	if err != nil {
		return nil, err
	}
	listed := false
	for _, n := range names {
		listed = listed || n == file
	}
	if !listed {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	link := apiURL(rp, s.api()+"/files/"+url.PathEscape(file))
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if file == manifest {
			if err := checkManifest(ctx, u, s.revision()); err != nil {
				return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
			}
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: contentTypeOf(file),
			Package: &artifact.Package{PURL: s.purl()}}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

var md5RevRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// checkManifest checks that a manifest matches its revision. A revision in hash mode is the manifest's summary
// hash: the MD5 of its "<file>: <md5>" lines, sorted by file name and each ended by a newline, without the
// timestamp on the first line (a revision in scm mode, a commit, is not checked).
func checkManifest(ctx context.Context, u *blob.Upload, rev string) error {
	if !md5RevRE.MatchString(rev) {
		return nil
	}
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxManifest+1))
	if err != nil {
		return err
	}
	if len(b) > maxManifest {
		return errors.New("the manifest is too large")
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	sums := map[string]string{}
	for _, l := range lines[1:] {
		if l == "" {
			continue
		}
		i := strings.LastIndex(l, ": ")
		if i < 0 {
			return fmt.Errorf("a malformed manifest line %q", l)
		}
		sums[l[:i]] = l[i+2:]
	}
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	sum := md5.New() //nolint:gosec // Conan names hash-mode revisions by an MD5 of the manifest; not a security use.
	for _, n := range names {
		_, _ = io.WriteString(sum, n+": "+sums[n]+"\n")
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != rev {
		return fmt.Errorf("the manifest's summary hash is %s, not the revision %s", got, rev)
	}
	return nil
}

// maxManifest caps a manifest read for its check.
const maxManifest = 16 << 20

// remotePackages returns an upstream recipe revision's packages and their settings (a package search).
func (h *handler) remotePackages(ctx context.Context, rp *repo.Repository, s scope) (map[string]packageInfo, error) {
	if !allowed(rp.Remote, s.ref.path()+"/") {
		return nil, nil
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/"+s.api()+"/search.json", apiURL(rp, s.api()+"/search"), metadataTTL(rp), func(b []byte) error {
		var d map[string]packageInfo
		if json.Unmarshal(b, &d) != nil {
			return errors.New("not a package search result")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var d map[string]packageInfo
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	for pkgid := range d {
		if !revRE.MatchString(pkgid) {
			delete(d, pkgid)
		}
	}
	return d, nil
}

// remoteSearch returns the references an upstream's recipe search finds, and drops those the remote excludes.
func (h *handler) remoteSearch(ctx context.Context, rp *repo.Repository, q url.Values) ([]ref, error) {
	sum := sha256.Sum256([]byte(q.Encode()))
	link := strings.TrimSuffix(rp.Remote.URL, "/") + "/v2/conans/search?" + q.Encode()
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/search/"+hex.EncodeToString(sum[:])+".json", link, metadataTTL(rp), func(b []byte) error {
		var d struct {
			Results []string `json:"results"`
		}
		if json.Unmarshal(b, &d) != nil || d.Results == nil {
			return errors.New("not a search result")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var d struct {
		Results []string `json:"results"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	var out []ref
	for _, s := range d.Results {
		if f, ok := parseRef(s); ok && allowed(rp.Remote, f.path()+"/") {
			out = append(out, f)
		}
	}
	return out, nil
}

// parseRef reads name/version[@user/channel], as a search result writes a reference.
func parseRef(s string) (ref, bool) {
	nv, uc, hasUC := strings.Cut(s, "@")
	name, version, ok := strings.Cut(nv, "/")
	f := ref{name: name, version: version, user: "_", channel: "_"}
	if hasUC {
		if f.user, f.channel, ok = strings.Cut(uc, "/"); !ok {
			return ref{}, false
		}
	}
	for _, p := range []string{f.name, f.version, f.user, f.channel} {
		if !partRE.MatchString(p) {
			return ref{}, false
		}
	}
	return f, ok && nameRE.MatchString(f.name) && f.version != "_"
}
