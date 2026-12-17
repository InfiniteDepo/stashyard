// SPDX-License-Identifier: Apache-2.0

package terraform

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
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
	"github.com/infinitedepo/stashyard/internal/unpack"
)

const (
	defaultMetadataTTL = 10 * time.Minute
	maxDoc             = 16 << 20
	maxArchive         = 2 << 30
	// permanent marks cached documents that never change (a version's download answer).
	permanent time.Duration = -1
)

// defaultFileHosts are where well-known registries serve archives, for remotes that list no remote.fileHosts.
var defaultFileHosts = map[string][]string{
	"registry.terraform.io": {"github.com", "codeload.github.com", "objects.githubusercontent.com",
		"release-assets.githubusercontent.com", "releases.hashicorp.com"},
	"registry.opentofu.org": {"github.com", "codeload.github.com", "objects.githubusercontent.com",
		"release-assets.githubusercontent.com"},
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

func fileHosts(rp *repo.Repository) []string {
	if len(rp.Remote.FileHosts) > 0 {
		return rp.Remote.FileHosts
	}
	if u, err := url.Parse(rp.Remote.URL); err == nil {
		return defaultFileHosts[u.Host]
	}
	return nil
}

func upstreamHost(rp *repo.Repository) string {
	u, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return ""
	}
	return u.Host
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

// cachedDoc returns an upstream JSON document cached at p: kept for ttl (or for good), fetched once across the
// cluster when missing or older, served from cache when the upstream is unreachable. A document that is not JSON
// never replaces the cached one.
func (h *handler) cachedDoc(ctx context.Context, rp *repo.Repository, p, link string, ttl time.Duration, check func([]byte) error) ([]byte, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if a != nil {
		// A cached copy that does not pass the check (stored before it existed) counts as missing.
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

// checkObject accepts a JSON object (service discovery).
func checkObject(b []byte) error {
	var v map[string]json.RawMessage
	if json.Unmarshal(b, &v) != nil || v == nil {
		return errors.New("not a JSON object")
	}
	return nil
}

// checkModuleVersions accepts a module versions answer: at least one module, each with a versions list.
func checkModuleVersions(b []byte) error {
	var d struct {
		Modules []struct {
			Versions []json.RawMessage `json:"versions"`
		} `json:"modules"`
	}
	if json.Unmarshal(b, &d) != nil || len(d.Modules) == 0 {
		return errors.New("not a module versions list")
	}
	for _, m := range d.Modules {
		if m.Versions == nil {
			return errors.New("a module without versions")
		}
	}
	return nil
}

// checkProviderVersions accepts a provider versions answer: a versions list.
func checkProviderVersions(b []byte) error {
	var d struct {
		Versions []json.RawMessage `json:"versions"`
	}
	if json.Unmarshal(b, &d) != nil || d.Versions == nil {
		return errors.New("not a provider versions list")
	}
	return nil
}

var sha256RE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// checkProviderDownload accepts a provider download answer: an archive name, a download URL and a SHA-256.
func checkProviderDownload(b []byte) error {
	var d providerDownload
	if json.Unmarshal(b, &d) != nil || !providerFileRE.MatchString(d.Filename) || !sha256RE.MatchString(d.Shasum) || d.DownloadURL == "" {
		return errors.New("not a provider download answer")
	}
	return nil
}

// serviceURL returns the base URL of an upstream registry service (modules.v1, providers.v1), from its service
// discovery document, which must keep it on the upstream's host.
func (h *handler) serviceURL(ctx context.Context, rp *repo.Repository, service string) (string, error) {
	base, err := url.Parse(strings.TrimSuffix(rp.Remote.URL, "/") + "/")
	if err != nil {
		return "", err
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/discovery.json", base.ResolveReference(&url.URL{Path: ".well-known/terraform.json"}).String(), metadataTTL(rp), checkObject)
	if err != nil {
		return "", err
	}
	var doc map[string]json.RawMessage
	var s string
	if json.Unmarshal(b, &doc) != nil || json.Unmarshal(doc[service], &s) != nil || s == "" {
		return "", fmt.Errorf("%w: the upstream registry offers no %s", remote.ErrUpstream, service)
	}
	u, err := base.Parse(s)
	if err != nil || u.Host != base.Host || u.Scheme != base.Scheme {
		return "", fmt.Errorf("%w: the upstream's %s is on another host or scheme", remote.ErrUpstream, service)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u.String(), nil
}

// remoteModuleVersions returns a remote module's versions.
func (h *handler) remoteModuleVersions(ctx context.Context, rp *repo.Repository, m module) ([]string, error) {
	if !allowed(rp.Remote, "modules/"+m.path()+"/") {
		return nil, nil
	}
	base, err := h.serviceURL(ctx, rp, "modules.v1")
	if err != nil {
		return nil, err
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/modules/"+m.path()+"/versions.json", base+m.path()+"/versions", metadataTTL(rp), checkModuleVersions)
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc struct {
		Modules []struct {
			Versions []struct {
				Version string `json:"version"`
			} `json:"versions"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%w: %s versions: %v", remote.ErrUpstream, m.path(), err) //nolint:errorlint // upstream data
	}
	var out []string
	for _, mod := range doc.Modules {
		for _, v := range mod.Versions {
			if versionRE.MatchString(v.Version) && !slices.Contains(out, v.Version) {
				out = append(out, v.Version)
			}
		}
	}
	return out, nil
}

// moduleGet is where an upstream registry says a module version's package is (its X-Terraform-Get).
type moduleGet struct {
	Get string `json:"get"`
}

// remoteModuleSource returns where a remote module version's archive comes from and the directory in it that
// holds the module, from the upstream's download answer (kept for good).
func (h *handler) remoteModuleSource(ctx context.Context, rp *repo.Repository, m module, version string) (link, ext, subdir string, err error) {
	if !allowed(rp.Remote, "modules/"+m.path()+"/") {
		return "", "", "", fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, m.path())
	}
	base, err := h.serviceURL(ctx, rp, "modules.v1")
	if err != nil {
		return "", "", "", err
	}
	download := base + m.path() + "/" + version + "/download"
	p := dirMeta + "/modules/" + m.path() + "/" + version + ".get.json"
	var g moduleGet
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err == nil {
		b, err := h.read(ctx, a, maxDoc)
		if err != nil {
			return "", "", "", err
		}
		_ = json.Unmarshal(b, &g)
	}
	if g.Get == "" {
		if rp.Remote.Offline {
			return "", "", "", fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		if g.Get, err = h.terraformGet(ctx, rp, download); err != nil {
			return "", "", "", err
		}
		b, _ := json.Marshal(g)
		upl, err := h.svc.Blobs.Ingest(ctx, strings.NewReader(string(b)), blob.Expect{Size: int64(len(b))})
		if err != nil {
			return "", "", "", err
		}
		defer upl.Discard(ctx)
		if _, err := h.svc.Artifacts.Put(ctx, rp.ID, p, upl, artifact.PutOptions{ContentType: "application/json", Overwrite: true}); err != nil {
			return "", "", "", err
		}
	}
	return archiveSource(g.Get, download)
}

// remoteModuleArchive returns a remote module version's archive, fetched once and kept.
func (h *handler) remoteModuleArchive(ctx context.Context, rp *repo.Repository, m module, version, ext string) (*artifact.Artifact, error) {
	p := "modules/" + m.path() + "/" + version + ext
	link, srcExt, subdir, err := h.remoteModuleSource(ctx, rp, m, version)
	if err != nil {
		return nil, err
	}
	if srcExt != ext {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	meta, _ := json.Marshal(moduleMeta{Subdir: subdir})
	return h.fetchFile(ctx, rp, p, link, blobExpect(), artifact.PutOptions{ContentType: contentTypeOf(ext), Metadata: meta,
		Package: &artifact.Package{PURL: "pkg:terraform/" + m.ns + "/" + m.name + "@" + version + "?system=" + m.system}})
}

// remoteModuleLocation returns a remote module version's archive extension and the module's directory in it.
// Terraform does not expand the "*" that stands for a GitHub tarball's single top-level directory, so for one the
// archive is fetched now (Terraform asks for it next) and the directory is named.
func (h *handler) remoteModuleLocation(ctx context.Context, rp *repo.Repository, m module, version string) (ext, subdir string, err error) {
	_, ext, subdir, err = h.remoteModuleSource(ctx, rp, m, version)
	if err != nil || !strings.HasPrefix(subdir, "*") {
		return ext, subdir, err
	}
	a, err := h.remoteModuleArchive(ctx, rp, m, version, ext)
	if err != nil {
		return "", "", err
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = rc.Close() }()
	top, err := topDir(rc)
	if err != nil {
		return "", "", fmt.Errorf("%w: %s: %v", remote.ErrUpstream, m.path(), err) //nolint:errorlint // reported, not matched
	}
	return ext, top + strings.TrimPrefix(subdir, "*"), nil
}

// Hardening caps on what topDir unpacks and the entries it reads: it needs the first entry, after pax global
// headers.
const (
	maxTopDirUnpacked = 16 << 20
	maxTopDirEntries  = 64
)

// topDir returns the single top-level directory of a tar.gz archive, from its first entry.
func topDir(r io.Reader) (string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return "", err
	}
	tr := unpack.NewTar(zr, maxTopDirUnpacked, maxTopDirEntries)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return "", fmt.Errorf("no top-level directory: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		top, _, _ := strings.Cut(strings.TrimPrefix(hdr.Name, "./"), "/")
		if top == "" || top == "." || top == ".." || strings.ContainsAny(top, "\\*?[") {
			return "", fmt.Errorf("bad first entry %q", hdr.Name)
		}
		return top, nil
	}
}

// terraformGet asks an upstream registry for a module version's download location (204 with X-Terraform-Get).
func (h *handler) terraformGet(ctx context.Context, rp *repo.Repository, download string) (string, error) {
	up, err := h.upstream(rp)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// download is on the upstream's own host: serviceURL refuses any other.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, download, nil) //nolint:gosec // G704: see above.
	if err != nil {
		return "", err
	}
	switch {
	case up.Username != "":
		req.SetBasicAuth(up.Username, up.Password)
	case up.Password != "":
		req.Header.Set("Authorization", "Bearer "+up.Password)
	}
	resp, err := h.svc.Fetcher.HTTPClient().Do(req) //nolint:gosec // G704: the upstream's own host (above).
	if err != nil {
		return "", fmt.Errorf("%w: %v", remote.ErrUpstream, err) //nolint:errorlint // reported, not matched
	}
	_ = resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", fmt.Errorf("%w: %s", remote.ErrNotFound, download)
	case resp.StatusCode >= 300:
		return "", fmt.Errorf("%w: the upstream answered HTTP %d for a module download", remote.ErrUpstream, resp.StatusCode)
	}
	g := resp.Header.Get("X-Terraform-Get")
	if g == "" {
		return "", fmt.Errorf("%w: the upstream gave no X-Terraform-Get", remote.ErrUpstream)
	}
	return g, nil
}

// archiveSource turns a module package address into an archive URL, its extension and the module's directory in
// it. Archives over http(s) are taken as they are; a git address on GitHub at a fixed ref becomes GitHub's tarball
// of that ref (whose single top-level directory "*" selects). Other git hosts, refs left out, and other getters
// cannot be cached.
func archiveSource(get, download string) (link, ext, subdir string, err error) {
	unsupported := fmt.Errorf("%w: the module package %q cannot be cached (an archive over https, or a GitHub repository at a ref)", remote.ErrUpstream, get)
	src := get
	if s, ok := strings.CutPrefix(src, "git::"); ok {
		src = s
		if !strings.HasPrefix(src, "https://github.com/") {
			return "", "", "", unsupported
		}
	} else if strings.HasPrefix(src, "github.com/") {
		src = "https://" + src
	} else if strings.Contains(src, "::") {
		return "", "", "", unsupported
	}
	base, err := url.Parse(download)
	if err != nil {
		return "", "", "", err
	}
	// The module's directory follows "//" in the path.
	query := ""
	if i := strings.Index(src, "?"); i >= 0 {
		src, query = src[:i], src[i:]
	}
	if i := strings.Index(strings.TrimPrefix(strings.TrimPrefix(src, "https://"), "http://"), "//"); i >= 0 {
		j := len(src) - len(strings.TrimPrefix(strings.TrimPrefix(src, "https://"), "http://")) + i
		src, subdir = src[:j], src[j+2:]
	}
	u, err := base.Parse(src + query)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", "", "", unsupported
	}
	if parts := strings.Split(strings.Trim(u.Path, "/"), "/"); u.Host == "github.com" && len(parts) == 2 {
		ref := u.Query().Get("ref")
		if ref == "" || strings.ContainsAny(ref, "/\\") {
			return "", "", "", unsupported // the default branch moves
		}
		sd := "*"
		if subdir != "" {
			sd += "/" + strings.Trim(subdir, "/")
		}
		return "https://codeload.github.com/" + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git") + "/tar.gz/" + url.PathEscape(ref), ".tar.gz", sd, nil
	}
	q := u.Query()
	archive := q.Get("archive")
	q.Del("archive")
	u.RawQuery = q.Encode()
	switch {
	case archive == "zip" || strings.HasSuffix(u.Path, ".zip"):
		ext = ".zip"
	case archive == "tar.gz" || archive == "tgz" || strings.HasSuffix(u.Path, ".tar.gz") || strings.HasSuffix(u.Path, ".tgz"):
		ext = ".tar.gz"
	default:
		return "", "", "", unsupported
	}
	return u.String(), ext, path.Clean("/" + subdir)[1:], nil
}

// fileSource decides how a file an upstream links is fetched: from the upstream's host with its credentials, or
// from a host the remote allows (remote.fileHosts) without them and never over plain http from an https upstream.
func (h *handler) fileSource(rp *repo.Repository, link string) (remote.Upstream, string, error) {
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
		return up, "", fmt.Errorf("%w: invalid file URL", remote.ErrUpstream)
	}
	u.User = nil
	if u.Scheme != "https" && base.Scheme == "https" {
		// Never over plain http from an https upstream, on its own host (its credentials) or another.
		return up, "", fmt.Errorf("%w: the upstream links a file over plain http", remote.ErrUpstream)
	}
	if u.Host == base.Host {
		return up, u.String(), nil
	}
	if !slices.Contains(fileHosts(rp), u.Host) {
		return up, "", fmt.Errorf("%w: the upstream links a file on %s, which remote.fileHosts does not list", remote.ErrUpstream, u.Host)
	}
	up.Username, up.Password = "", ""
	return up, u.String(), nil
}

// fetchFile fetches an upstream file into rp at p once across the cluster and keeps it.
func (h *handler) fetchFile(ctx context.Context, rp *repo.Repository, p, link string, exp blob.Expect, opts artifact.PutOptions) (*artifact.Artifact, error) {
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, link, err := h.fileSource(rp, link)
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
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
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

// upstreamVersions is an upstream registry's provider versions document.
type upstreamVersions struct {
	Versions []struct {
		Version   string   `json:"version"`
		Protocols []string `json:"protocols"`
		Platforms []struct {
			OS   string `json:"os"`
			Arch string `json:"arch"`
		} `json:"platforms"`
	} `json:"versions"`
}

// remoteProviderVersions returns a remote provider's versions, from the upstream registry the remote names (the
// mirror address's host must be the upstream's).
func (h *handler) remoteProviderVersions(ctx context.Context, rp *repo.Repository, p provider) (*upstreamVersions, error) {
	if p.host != upstreamHost(rp) || !allowed(rp.Remote, "providers/"+p.path()+"/") {
		return &upstreamVersions{}, nil
	}
	base, err := h.serviceURL(ctx, rp, "providers.v1")
	if err != nil {
		return nil, err
	}
	b, err := h.cachedDoc(ctx, rp, dirMeta+"/providers/"+p.ns+"/"+p.typ+"/versions.json", base+p.ns+"/"+p.typ+"/versions", metadataTTL(rp), checkProviderVersions)
	if isNotFound(err) {
		return &upstreamVersions{}, nil
	}
	if err != nil {
		return nil, err
	}
	var doc upstreamVersions
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%w: %s versions: %v", remote.ErrUpstream, p.path(), err) //nolint:errorlint // upstream data
	}
	return &doc, nil
}

// providerDownload is an upstream registry's answer for one provider archive.
type providerDownload struct {
	Filename    string `json:"filename"`
	DownloadURL string `json:"download_url"`
	Shasum      string `json:"shasum"`
}

func (h *handler) remoteProviderDownload(ctx context.Context, rp *repo.Repository, p provider, version, osName, arch string) (*providerDownload, error) {
	docPath := dirMeta + "/providers/" + p.ns + "/" + p.typ + "/" + version + "/" + osName + "_" + arch + ".json"
	// A download answer is kept for good: once cached, it is served without the service discovery document, whose
	// revalidation (once per platform of a version) would otherwise wait on an unreachable upstream each time.
	var b []byte
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, docPath); err == nil {
		if cb, err := h.read(ctx, a, maxDoc); err == nil && checkProviderDownload(cb) == nil {
			b = cb
		}
	}
	if b == nil {
		base, err := h.serviceURL(ctx, rp, "providers.v1")
		if err != nil {
			return nil, err
		}
		link := base + p.ns + "/" + p.typ + "/" + version + "/download/" + osName + "/" + arch
		if b, err = h.cachedDoc(ctx, rp, docPath, link, permanent, checkProviderDownload); err != nil {
			return nil, err
		}
	}
	var d providerDownload
	if json.Unmarshal(b, &d) != nil || checkProviderDownload(b) != nil {
		return nil, fmt.Errorf("%w: an invalid download answer for %s %s %s_%s", remote.ErrUpstream, p.path(), version, osName, arch)
	}
	d.Filename = canonicalProviderFile(d.Filename)
	return &d, nil
}

func blobExpect() blob.Expect { return blob.Expect{Size: -1, MaxSize: maxArchive} }
