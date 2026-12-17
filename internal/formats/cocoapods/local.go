// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"archive/tar"
	"compress/gzip"
	"context"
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
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

// maxPodspec caps a podspec read from an archive.
const maxPodspec = 1 << 20

// defaultMaxPodUnpacked is what an uploaded .tar.gz may unpack to while its podspec is looked for, unless
// formats.cocoapods.maxUnpackedSize says otherwise: binary frameworks and debug symbols make large pods, and a
// gzip stream cannot be skipped through without decompressing it.
const defaultMaxPodUnpacked = 4 << 30

// maxPodEntries caps the entries of an uploaded .tar.gz or .zip. A variable for tests.
var maxPodEntries = 100_000

// podMeta is an uploaded archive's metadata: the podspec it carries.
type podMeta struct {
	Podspec json.RawMessage `json:"podspec"`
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local cocoapods repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}

func contentTypeOf(file string) string {
	if strings.HasSuffix(file, ".zip") {
		return "application/zip"
	}
	return "application/gzip"
}

// upload stores a pod version's source archive, which must carry <Name>.podspec.json (at its root or in its single
// top-level directory) naming the same pod and version. A version holds one archive, immutable unless overwrite
// rules (or local.allowOverwrite) allow replacing both it and the new archive's path: the same archive again
// succeeds (a retried upload), another is refused with 409.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version, file string) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	p := name + "/" + version + "/" + file
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, "", auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	spec, err := h.archivePodspec(ctx, upl, name, file)
	if err == nil {
		err = checkPodspec(spec, name, version)
	}
	if errors.Is(err, unpack.ErrTooLarge) {
		h.fail(w, err) // 413
		return
	}
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	meta, _ := json.Marshal(podMeta{Podspec: spec})
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		siblings, err := h.svc.Artifacts.List(ctx, target.ID, name+"/"+version+"/", "", 10)
		if err != nil {
			return err
		}
		for _, old := range siblings {
			switch {
			case old.Path == p && old.Digest == upl.Digest:
				a = old // the same archive again: a retried upload
				return nil
			case !target.Local.CanOverwrite(p) || !target.Local.CanOverwrite(old.Path):
				// Replacing the version's archive with one of another type deletes the old one: both must be allowed.
				return fmt.Errorf("%w: %s %s already has an archive (%s)", artifact.ErrExists, name, version, path.Base(old.Path))
			case old.Path != p:
				if err := h.svc.Artifacts.Delete(ctx, target.ID, old.Path); err != nil && !errors.Is(err, artifact.ErrNotFound) {
					return err
				}
			}
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: contentTypeOf(file),
			Overwrite: target.Local.CanOverwrite(p), Metadata: meta,
			Package: &artifact.Package{PURL: "pkg:cocoapods/" + name + "@" + version}, UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, name, version)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("package uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	httpx.JSON(w, http.StatusCreated, map[string]string{"path": p})
}

// archivePodspec reads <name>.podspec.json from an uploaded archive: at its root or in its single top-level
// directory.
func (h *handler) archivePodspec(ctx context.Context, upl *blob.Upload, name, file string) (json.RawMessage, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	limit := h.svc.MaxPodUnpacked
	if limit <= 0 {
		limit = defaultMaxPodUnpacked
	}
	return readArchivePodspec(rc, name, file, limit)
}

// readArchivePodspec reads <name>.podspec.json from the archive file (a .zip or a .tar.gz) that rc reads, within
// maxUnpacked bytes and maxPodEntries entries.
func readArchivePodspec(rc io.Reader, name, file string, maxUnpacked int64) (json.RawMessage, error) {
	want := name + ".podspec.json"
	atTop := func(entry string) bool {
		entry = strings.TrimPrefix(entry, "./")
		dir, base := path.Split(entry)
		return base == want && strings.Count(dir, "/") <= 1
	}
	if strings.HasSuffix(file, ".zip") {
		// zip needs random access: spool to a temporary file.
		f, err := os.CreateTemp("", "stashyard-pod-*.zip")
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
		n, err := io.Copy(f, rc)
		if err != nil {
			return nil, err
		}
		zr, err := unpack.OpenZip(f, n, maxPodEntries)
		if errors.Is(err, unpack.ErrTooLarge) {
			return nil, err
		}
		if err != nil {
			return nil, errors.New("not a zip archive")
		}
		for _, e := range zr.File {
			if atTop(e.Name) && !e.FileInfo().IsDir() {
				er, err := e.Open()
				if err != nil {
					return nil, err
				}
				defer func() { _ = er.Close() }()
				return readPodspec(er)
			}
		}
		return nil, fmt.Errorf("the archive has no %s at its root", want)
	}
	zr, err := gzip.NewReader(rc)
	if err != nil {
		return nil, errors.New("not a gzip archive")
	}
	tr := unpack.NewTar(zr, maxUnpacked, maxPodEntries)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("the archive has no %s at its root (convert a Ruby podspec with pod ipc spec)", want)
		}
		if errors.Is(err, unpack.ErrTooLarge) {
			return nil, err
		}
		if err != nil {
			return nil, errors.New("not a tar.gz archive")
		}
		if hdr.Typeflag == tar.TypeReg && atTop(hdr.Name) {
			return readPodspec(tr)
		}
	}
}

func readPodspec(r io.Reader) (json.RawMessage, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxPodspec+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPodspec {
		return nil, errors.New("the podspec is too large")
	}
	return b, nil
}

// checkPodspec checks that a podspec is a JSON object naming the pod and version.
func checkPodspec(spec []byte, name, version string) error {
	var s struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(spec, &obj) != nil || json.Unmarshal(spec, &s) != nil {
		return errors.New("the podspec is not a JSON object")
	}
	if s.Name != name || s.Version != version {
		return fmt.Errorf("the podspec is for %s %s, not %s %s", s.Name, s.Version, name, version)
	}
	return nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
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
	if err := h.svc.Artifacts.Delete(r.Context(), target.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// localPod is an uploaded version: its archive and podspec.
type localPod struct {
	a    *artifact.Artifact
	spec json.RawMessage
}

// maxLocalPods and maxLocalVersions bound what a shard or pod listing reads of a local repository.
const (
	maxLocalPods     = 1 << 20
	maxLocalVersions = 100000
)

// localVersions returns a local repository's pod versions and their archives' paths, by pod name, for the names
// keep accepts. It reads paths only: a podspec is loaded when one is served.
func (h *handler) localVersions(ctx context.Context, rp *repo.Repository, keep func(name string) bool) (map[string]map[string]string, error) {
	names, err := h.svc.Artifacts.Tree(ctx, rp.ID, "", maxLocalPods)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	for _, e := range names {
		if !e.Folder || !nameRE.MatchString(e.Name) || !keep(e.Name) {
			continue
		}
		paths, err := h.svc.Artifacts.Paths(ctx, rp.ID, e.Name+"/", maxLocalVersions)
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			parts := strings.Split(p.Path, "/")
			if len(parts) != 3 || !versionRE.MatchString(parts[1]) || !fileRE.MatchString(parts[2]) {
				continue
			}
			if out[e.Name] == nil {
				out[e.Name] = map[string]string{}
			}
			out[e.Name][parts[1]] = p.Path
		}
	}
	return out, nil
}

// localPod returns a local repository's archive of a pod version.
func (h *handler) localPod(ctx context.Context, rp *repo.Repository, name, version string) (*localPod, error) {
	page, err := h.svc.Artifacts.List(ctx, rp.ID, name+"/"+version+"/", "", 10)
	if err != nil {
		return nil, err
	}
	for _, a := range page {
		var m podMeta
		if json.Unmarshal(a.Metadata, &m) == nil && len(m.Podspec) > 0 && !strings.Contains(strings.TrimPrefix(a.Path, name+"/"+version+"/"), "/") {
			return &localPod{a: a, spec: m.Podspec}, nil
		}
	}
	return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, name, version)
}

// hosts reports whether a local repository among members (or nested in virtual members) holds the pod name,
// whatever the caller may read: remote versions of it then stay hidden.
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, name string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, m.ID, name+"/", "", 1)
			if err != nil || len(page) > 0 {
				return len(page) > 0, err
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
