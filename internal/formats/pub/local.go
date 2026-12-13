// SPDX-License-Identifier: Apache-2.0

package pub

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
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxPubspec caps a pubspec.yaml read from an archive.
const maxPubspec = 1 << 20

// meta is an uploaded archive's metadata: its pubspec (as JSON) and SHA-256.
type meta struct {
	Pubspec json.RawMessage `json:"pubspec"`
	SHA256  string          `json:"sha256"`
}

// uploadURL answers dart pub publish's first request: where to send the archive. It checks that the caller may
// publish here, so a refused publish fails before the archive is sent.
func (h *handler) uploadURL(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if _, ok := h.publisher(w, r, rp); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": h.hostedURL(r, rp) + "/api/packages/versions/newUpload", "fields": map[string]string{}})
}

// publisher checks that the caller is logged in and may deploy to rp and its deploy target, which it returns.
func (h *handler) publisher(w http.ResponseWriter, r *http.Request, rp *repo.Repository) (*repo.Repository, bool) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to publish", auth.ErrUnauthenticated)) // before reading the body
		return nil, false
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return nil, false
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, "", auth.Deploy); err != nil {
			h.fail(w, err)
			return nil, false
		}
	}
	return target, true
}

// upload stores a published archive (the multipart field "file") at <name>/<version>.tar.gz, by the name and
// version its pubspec.yaml gives. A version is immutable unless local.allowOverwrite: the same archive again
// succeeds (a retried publish), another is refused with 409. It answers 204 with the finish URL, as pub expects.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	target, ok := h.publisher(w, r, rp)
	if !ok {
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		h.fail(w, fmt.Errorf("%w: expected a multipart upload with the archive as \"file\"", httpx.ErrBadRequest))
		return
	}
	var upl *blob.Upload
	for upl == nil {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			h.fail(w, fmt.Errorf("%w: the upload has no \"file\" field", httpx.ErrBadRequest))
			return
		}
		if err != nil {
			h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
			return
		}
		if part.FormName() == "file" {
			if upl, err = h.svc.Blobs.Ingest(ctx, part, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize}); err != nil {
				h.fail(w, err)
				return
			}
		}
		_ = part.Close()
	}
	defer upl.Discard(ctx)
	spec, name, version, err := uploadedPubspec(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	p := archivePath(name, version)
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	b, err := json.Marshal(meta{Pubspec: spec, SHA256: strings.TrimPrefix(upl.Digest, "sha256:")})
	if err != nil {
		h.fail(w, err)
		return
	}
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same archive again: a retried publish
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s %s is already published with other content", artifact.ErrExists, name, version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/gzip",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: purlOf(name, version)},
			UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("package uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	q := url.Values{"package": {name}, "version": {version}}
	w.Header().Set("Location", h.hostedURL(r, rp)+"/api/packages/versions/newUploadFinish?"+q.Encode())
	w.WriteHeader(http.StatusNoContent)
}

// uploadFinish reports a publish's outcome: the version is stored by the time pub asks.
func (h *handler) uploadFinish(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	target, ok := h.publisher(w, r, rp)
	if !ok {
		return
	}
	name, version := r.URL.Query().Get("package"), r.URL.Query().Get("version")
	if !nameRE.MatchString(name) || !versionRE.MatchString(version) {
		h.fail(w, fmt.Errorf("%w: unknown upload", httpx.ErrNotFound))
		return
	}
	if _, err := h.svc.Artifacts.Get(r.Context(), target.ID, archivePath(name, version)); err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": map[string]string{
		"message": fmt.Sprintf("Successfully uploaded %s version %s to %s.", name, version, target.Name)}})
}

// uploadedPubspec reads an archive's pubspec.yaml (at its root) as JSON, with the name and version it gives.
func uploadedPubspec(ctx context.Context, upl *blob.Upload) (json.RawMessage, string, string, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, "", "", err
	}
	defer func() { _ = rc.Close() }()
	y, err := readPubspec(rc)
	if err != nil {
		return nil, "", "", err
	}
	return parsePubspec(y)
}

// maxUnpacked caps how much of an archive is decompressed while it is read (pub.dev caps packages at 256 MiB
// unpacked). A variable for tests.
var maxUnpacked int64 = 256 << 20

// capReader fails once more than n bytes are read through it.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, fmt.Errorf("the archive is larger than %d MiB unpacked", maxUnpacked>>20)
	}
	return n, err
}

// readPubspec returns the pubspec.yaml at the root of a .tar.gz. The whole archive is read (within maxUnpacked), so
// one with two root pubspec.yaml entries, which tools would read differently, is refused.
func readPubspec(r io.Reader) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("the archive is not a .tar.gz")
	}
	tr := tar.NewReader(&capReader{r: zr, n: maxUnpacked})
	var spec []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the archive is not a readable .tar.gz: %w", err)
		}
		if path.Clean(strings.TrimPrefix(hdr.Name, "./")) != "pubspec.yaml" {
			continue
		}
		if spec != nil || hdr.Typeflag != tar.TypeReg {
			return nil, errors.New("the archive has more than one pubspec.yaml at its root")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxPubspec+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxPubspec {
			return nil, errors.New("pubspec.yaml is too large")
		}
		spec = b
	}
	if spec == nil {
		return nil, errors.New("the archive has no pubspec.yaml at its root")
	}
	return spec, nil
}

// reservedWords are the Dart reserved words, which pub refuses as package names.
var reservedWords = map[string]bool{
	"assert": true, "break": true, "case": true, "catch": true, "class": true, "const": true, "continue": true,
	"default": true, "do": true, "else": true, "enum": true, "extends": true, "false": true, "final": true,
	"finally": true, "for": true, "if": true, "in": true, "is": true, "new": true, "null": true, "rethrow": true,
	"return": true, "super": true, "switch": true, "this": true, "throw": true, "true": true, "try": true,
	"var": true, "void": true, "while": true, "with": true,
}

// parsePubspec turns a pubspec.yaml into JSON and checks its name and version.
func parsePubspec(y []byte) (json.RawMessage, string, string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(y, &doc); err != nil || doc == nil {
		return nil, "", "", errors.New("pubspec.yaml is not a YAML mapping")
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, "", "", fmt.Errorf("pubspec.yaml cannot be given as JSON: %w", err)
	}
	name, _ := doc["name"].(string)
	version, _ := doc["version"].(string)
	if !nameRE.MatchString(name) || reservedWords[name] {
		return nil, "", "", errors.New("pubspec.yaml has no valid name (a lowercase identifier, not a Dart reserved word)")
	}
	if !versionRE.MatchString(version) {
		return nil, "", "", errors.New("pubspec.yaml has no valid version (a semantic version, such as 1.2.3)")
	}
	return b, name, version, nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	ctx := r.Context()
	p := archivePath(name, version)
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	if err := h.svc.Artifacts.Delete(ctx, target.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// hosts reports whether a local repository among members (or nested in virtual members) holds any version of a
// package, whatever the caller may read: remote versions of it then stay hidden (dependency confusion).
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, name string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, m.ID, name+"/", "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), name, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// resolve finds a version's archive in rp: stored, cached, or (for a remote) fetched. Through a virtual
// repository, a remote member never serves a package a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, name, version string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := archivePath(name, version)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteArchive(ctx, rp, name, version)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, m := range h.allMembers(ctx, rp) {
			if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, name, version, depth+1, localOnly)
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

// download serves an archive, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	p := archivePath(name, version)
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, name, version, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/gzip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local pub repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}
