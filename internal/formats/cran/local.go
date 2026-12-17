// SPDX-License-Identifier: Apache-2.0

package cran

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // R's indexes give MD5 sums
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

// maxDescription caps a DESCRIPTION file read from a package.
const maxDescription = 1 << 20

// maxUnpacked caps how much of a package is decompressed while it is read. A variable for tests.
var maxUnpacked int64 = 2 << 30

// meta is an uploaded package's metadata: its index entry (DESCRIPTION's index fields and the file's MD5).
type meta struct {
	Index record `json:"index"`
}

func contentType(f pkgFile) string {
	if f.ext() == ".zip" {
		return "application/zip"
	}
	return "application/gzip"
}

// upload stores a package file at its path. Its DESCRIPTION must name the package and version its file name gives;
// a binary's must say when it was built (Built), a source package's must not. A version is immutable unless
// local.allowOverwrite: the same file again succeeds, another is refused with 409.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, f pkgFile) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	p := f.path()
	for _, res := range []string{"", p} {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, res, auth.Deploy); err != nil {
				h.fail(w, err)
				return
			}
		}
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: r.ContentLength, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	desc, sum, err := uploadedDescription(ctx, upl, f)
	if err == nil {
		err = checkDescription(desc, f)
	}
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	b, err := json.Marshal(meta{Index: indexRecord(desc, sum)})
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
			a = old // the same file again: a retried upload
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s is already uploaded with other content", artifact.ErrExists, p)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: contentType(f),
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: purlOf(f.name, f.version)},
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
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintf(w, "uploaded %s %s to %s\n", f.name, f.version, target.Name)
}

// checkDescription checks a package's DESCRIPTION against its file. A field given twice is refused: R reads the
// last, the index the first.
func checkDescription(desc record, f pkgFile) error {
	seen := map[string]bool{}
	for _, fl := range desc {
		if seen[fl.Key] {
			return fmt.Errorf("DESCRIPTION gives %s more than once", fl.Key)
		}
		seen[fl.Key] = true
	}
	if got := desc.get("Package"); got != f.name {
		return fmt.Errorf("DESCRIPTION names the package %q, the file name %q", got, f.name)
	}
	if got := desc.get("Version"); got != f.version {
		return fmt.Errorf("DESCRIPTION gives the version %q, the file name %q", got, f.version)
	}
	built := desc.get("Built") != ""
	if f.dir == srcDir && built {
		return errors.New("a binary package (its DESCRIPTION has Built) uploaded as a source package")
	}
	if f.dir != srcDir && !built {
		return errors.New("a source package (its DESCRIPTION has no Built) uploaded as a binary package")
	}
	return nil
}

// uploadedDescription reads a package file's DESCRIPTION (at <name>/DESCRIPTION) and its MD5.
func uploadedDescription(ctx context.Context, upl *blob.Upload, f pkgFile) (record, string, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rc.Close() }()
	sum := md5.New() //nolint:gosec // R's indexes give MD5 sums
	var b []byte
	if f.ext() == ".zip" {
		b, err = zipDescription(io.TeeReader(rc, sum), upl.Size, f.name)
	} else {
		b, err = tarDescription(io.TeeReader(rc, sum), f.name)
	}
	if err != nil {
		return nil, "", err
	}
	if _, err := io.Copy(sum, rc); err != nil {
		return nil, "", err
	}
	recs, err := parseDCF(b)
	if err != nil || len(recs) != 1 {
		return nil, "", errors.New("DESCRIPTION is not a single DCF record")
	}
	return recs[0], hex.EncodeToString(sum.Sum(nil)), nil
}

// capReader fails once more than n bytes are read through it.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, fmt.Errorf("the package is larger than %d MiB unpacked", maxUnpacked>>20)
	}
	return n, err
}

// isDescription reports whether an archive entry is the package's DESCRIPTION.
func isDescription(entry, name string) bool {
	return path.Clean(strings.TrimPrefix(entry, "./")) == name+"/DESCRIPTION"
}

// tarDescription returns <name>/DESCRIPTION of a .tar.gz. The whole archive is read (within maxUnpacked), so one
// with two, which tools would read differently, is refused.
func tarDescription(r io.Reader, name string) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("the package is not a .tar.gz")
	}
	tr := tar.NewReader(&capReader{r: zr, n: maxUnpacked})
	var desc []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the package is not a readable .tar.gz: %w", err)
		}
		if !isDescription(hdr.Name, name) {
			continue
		}
		if desc != nil || hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the package has more than one %s/DESCRIPTION", name)
		}
		if desc, err = readCapped(tr); err != nil {
			return nil, err
		}
	}
	if desc == nil {
		return nil, fmt.Errorf("the package has no %s/DESCRIPTION", name)
	}
	return desc, nil
}

// zipDescription returns <name>/DESCRIPTION of a .zip, which it spools to a temporary file to read.
func zipDescription(r io.Reader, size int64, name string) ([]byte, error) {
	tmp, err := os.CreateTemp("", "stashyard-cran-*.zip")
	if err != nil {
		return nil, err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	n, err := io.Copy(tmp, r)
	if err != nil {
		return nil, err
	}
	if n != size {
		return nil, errors.New("the package changed while it was read")
	}
	zr, err := unpack.OpenZip(tmp, n, unpack.MaxEntries)
	if errors.Is(err, unpack.ErrTooLarge) {
		return nil, err
	}
	if err != nil {
		return nil, errors.New("the package is not a .zip")
	}
	var desc []byte
	for _, zf := range zr.File {
		if !isDescription(zf.Name, name) {
			continue
		}
		if desc != nil || !zf.Mode().IsRegular() {
			return nil, fmt.Errorf("the package has more than one %s/DESCRIPTION", name)
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, fmt.Errorf("the package is not a readable .zip: %w", err)
		}
		desc, err = readCapped(rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
	}
	if desc == nil {
		return nil, fmt.Errorf("the package has no %s/DESCRIPTION", name)
	}
	return desc, nil
}

func readCapped(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxDescription+1))
	if err != nil {
		return nil, fmt.Errorf("the package is not readable: %w", err)
	}
	if len(b) > maxDescription {
		return nil, errors.New("DESCRIPTION is too large")
	}
	return b, nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, f pkgFile) {
	ctx := r.Context()
	p := f.path()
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

// resolve finds a package file in rp: stored, cached, or (for a remote) fetched. Through a virtual repository, a
// remote member never serves a package a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, f pkgFile, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := f.path()
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteFile(ctx, rp, f)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			hosted, err := h.localNames(ctx, h.allMembers(ctx, rp), depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted[f.name]
		}
		var firstErr error
		for _, m := range h.allMembers(ctx, rp) {
			if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, f, depth+1, localOnly)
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

// download serves a package file, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, f pkgFile) {
	if err := h.svc.Auth.Authorize(r, rp, f.path(), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, f, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = contentType(f)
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local cran repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}
