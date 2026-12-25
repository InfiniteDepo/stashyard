// SPDX-License-Identifier: Apache-2.0

package bazel

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxModuleFile caps a MODULE.bazel, read from an archive or an upstream.
const maxModuleFile = 4 << 20

// maxUnpacked caps how much of an archive is decompressed while it is read. A variable for tests.
var maxUnpacked int64 = 4 << 30

// meta is a published archive's metadata: its MODULE.bazel and what source.json gives for it.
type meta struct {
	ModuleFile         string `json:"module_bazel"`
	StripPrefix        string `json:"strip_prefix,omitempty"`
	Integrity          string `json:"integrity"`
	CompatibilityLevel int    `json:"compatibility_level,omitempty"`
}

// integrity is the Subresource Integrity form of a "sha256:<hex>" digest, as source.json gives it.
func integrity(digest string) string {
	b, _ := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	return "sha256-" + base64.StdEncoding.EncodeToString(b)
}

// publisher checks that the caller is logged in and may take action (deploy or delete) on rp and its deploy target,
// at the repository's root and at p, and returns the deploy target. Anonymous callers are refused first.
func (h *handler) publisher(r *http.Request, rp *repo.Repository, p string, action auth.Action) (*repo.Repository, error) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in to publish or delete modules", auth.ErrUnauthenticated) // before reading the body
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	for _, res := range []string{"", p} {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, res, action); err != nil {
				return nil, err
			}
		}
	}
	return target, nil
}

// uploadBody returns the archive of a publish: a multipart "file" field, or the request body.
func uploadBody(r *http.Request) (io.Reader, func(), error) {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "multipart/form-data" {
		return r.Body, func() {}, nil
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, nil, err
	}
	for {
		part, err := mr.NextPart()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, nil, errors.New(`the upload has no "file" field`)
			}
			return nil, nil, err
		}
		if part.FormName() == "file" {
			return part, func() { _ = part.Close() }, nil
		}
		_ = part.Close()
	}
}

// upload stores a module version published with POST /api/modules, at <name>/<version>/<name>-<version>.tar.gz
// by what its MODULE.bazel declares. A version is immutable unless local.allowOverwrite: the same archive again
// succeeds (a retried publish), another is refused with 409.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, "", auth.Deploy)
	if err != nil {
		h.fail(w, err)
		return
	}
	body, done, err := uploadBody(r)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	done()
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	md, decl, err := uploadedModule(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	p := archivePath(decl.Name, decl.Version)
	if _, err := h.publisher(r, rp, p, auth.Deploy); err != nil {
		h.fail(w, err)
		return
	}
	b, _ := json.Marshal(md)
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same archive again: a retried publish
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s@%s is already published with other content", artifact.ErrExists, decl.Name, decl.Version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/gzip",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: purl(decl.Name, decl.Version)},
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
	h.svc.Log.Info("module version published", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	writeJSON(w, http.StatusCreated, map[string]string{"module": decl.Name, "version": decl.Version,
		"source": "/modules/" + decl.Name + "/" + decl.Version + "/source.json", "integrity": md.Integrity})
}

// uploadedModule reads an archive's MODULE.bazel and what source.json gives for the archive.
func uploadedModule(ctx context.Context, upl *blob.Upload) (meta, moduleDecl, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return meta{}, moduleDecl{}, err
	}
	defer func() { _ = rc.Close() }()
	src, prefix, err := readModuleArchive(rc)
	if err != nil {
		return meta{}, moduleDecl{}, err
	}
	decl, err := parseModuleFile(src)
	if err != nil {
		return meta{}, moduleDecl{}, err
	}
	return meta{ModuleFile: string(src), StripPrefix: prefix, Integrity: integrity(upl.Digest),
		CompatibilityLevel: decl.CompatibilityLevel}, decl, nil
}

// capReader fails once more than n bytes are read through it, and on every read after.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n < 0 {
		return 0, fmt.Errorf("the archive is larger than %d MiB unpacked", maxUnpacked>>20)
	}
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, fmt.Errorf("the archive is larger than %d MiB unpacked", maxUnpacked>>20)
	}
	return n, err
}

// readModuleArchive returns the MODULE.bazel of a .tar.gz source archive, at its top or else in its one top
// directory (which source.json then strips), and that directory. Module files deeper down are other modules
// (examples, tests) and do not count. The whole archive is read (within maxUnpacked): one whose module file is in a
// top directory with entries beside it, or with two entries for the module file Bazel reads, is refused.
func readModuleArchive(r io.Reader) ([]byte, string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, "", errors.New("the module is not a .tar.gz")
	}
	tr := tar.NewReader(&capReader{r: zr, n: maxUnpacked})
	var (
		tops    = map[string]bool{}
		rootMod []byte
		dirMod  []byte
		dir     string
		files   int
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("the module is not a readable .tar.gz: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue // git archive's pax header names the commit
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) {
			continue
		}
		files++
		top, rest, nested := strings.Cut(name, "/")
		tops[top] = true
		isMod := (!nested && name == "MODULE.bazel") || (nested && rest == "MODULE.bazel")
		if !isMod {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, "", errors.New("MODULE.bazel is not a regular file")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxModuleFile+1))
		if err != nil {
			return nil, "", fmt.Errorf("the module is not a readable .tar.gz: %w", err)
		}
		if len(b) > maxModuleFile {
			return nil, "", errors.New("MODULE.bazel is too large")
		}
		switch {
		case !nested && rootMod == nil:
			rootMod = b
		case nested && (dirMod == nil || top != dir):
			dirMod, dir = b, top
		default:
			return nil, "", fmt.Errorf("the archive has %s twice", name)
		}
	}
	switch {
	case files == 0:
		return nil, "", errors.New("the archive is empty")
	case rootMod != nil:
		return rootMod, "", nil
	case dirMod != nil && len(tops) > 1:
		return nil, "", fmt.Errorf("the module's MODULE.bazel is in %s/, but the archive has files outside it", dir)
	case dirMod != nil:
		return dirMod, dir, nil
	}
	return nil, "", errors.New("the archive has no MODULE.bazel at its top or in its top directory")
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	ctx := r.Context()
	p := archivePath(name, version)
	target, err := h.publisher(r, rp, p, auth.Delete)
	if err != nil {
		h.fail(w, err)
		return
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

// listAll returns every artifact in repoID whose path starts with prefix, a page at a time.
func (h *handler) listAll(ctx context.Context, repoID int64, prefix string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, repoID, prefix, after, 1000)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// localVersions returns the versions of a module a local repository hosts.
func (h *handler) localVersions(ctx context.Context, rp *repo.Repository, name string) ([]string, error) {
	page, err := h.listAll(ctx, rp.ID, name+"/")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range page {
		v, file, ok := strings.Cut(strings.TrimPrefix(a.Path, name+"/"), "/")
		if ok && validVersion(v) && file == archiveName(name, v) && readMeta(a.Metadata) != nil {
			out = append(out, v)
		}
	}
	return out, nil
}

// readMeta reads a published archive's metadata; nil for a file stored at its path by other means, which is no
// module version.
func readMeta(b []byte) *meta {
	var md meta
	if json.Unmarshal(b, &md) != nil || md.ModuleFile == "" || md.Integrity == "" {
		return nil
	}
	return &md
}

// localMeta returns a hosted version's archive and its metadata.
func (h *handler) localMeta(ctx context.Context, rp *repo.Repository, name, version string) (*artifact.Artifact, meta, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, archivePath(name, version))
	if err != nil {
		return nil, meta{}, err
	}
	md := readMeta(a.Metadata)
	if md == nil {
		return nil, meta{}, fmt.Errorf("%w: %s@%s: the file at its path was not published as a module", artifact.ErrNotFound, name, version)
	}
	return a, *md, nil
}
