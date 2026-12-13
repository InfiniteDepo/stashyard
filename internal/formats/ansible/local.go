// SPDX-License-Identifier: Apache-2.0

package ansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// maxManifest caps MANIFEST.json read from an archive.
	maxManifest = 4 << 20
	// maxField caps a multipart field other than the archive.
	maxField = 1024
)

// maxUnpacked caps how much of an archive is decompressed while it is read. A variable for tests.
var maxUnpacked int64 = 1 << 30

// meta is a stored archive's metadata: its dependencies, as MANIFEST.json gives them.
type meta struct {
	Dependencies map[string]string `json:"dependencies"`
}

// importRecord is a publish's outcome, which ansible-galaxy polls.
type importRecord struct {
	ID        string    `json:"id"`
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Finished  time.Time `json:"finished_at"`
}

func importPath(id string) string { return dirMeta + "/imports/" + id + ".json" }

// publisher checks that the caller is logged in and may deploy to rp and its deploy target, which it returns.
func (h *handler) publisher(r *http.Request, rp *repo.Repository, p string) (*repo.Repository, error) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in to publish", auth.ErrUnauthenticated) // before reading the body
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	for _, res := range []string{"", p} {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, res, auth.Deploy); err != nil {
				return nil, err
			}
		}
	}
	return target, nil
}

// upload stores a collection published with ansible-galaxy collection publish (multipart: "file", and its
// "sha256"), at <ns>/<name>/<ns>-<name>-<version>.tar.gz by what its MANIFEST.json gives. A version is immutable
// unless local.allowOverwrite: the same archive again succeeds (a retried publish), another is refused with 409. The
// import is done by the time the answer is sent; it gives the task ansible-galaxy polls.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, "")
	if err != nil {
		h.fail(w, err)
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		h.fail(w, fmt.Errorf("%w: expected a multipart upload with the archive as \"file\"", httpx.ErrBadRequest))
		return
	}
	var upl *blob.Upload
	var filename, sum string
	defer func() {
		if upl != nil {
			upl.Discard(ctx)
		}
	}()
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
			return
		}
		switch part.FormName() {
		case "file":
			if upl != nil {
				h.fail(w, fmt.Errorf("%w: more than one \"file\"", httpx.ErrBadRequest))
				return
			}
			filename = part.FileName()
			var body io.Reader = part
			if strings.EqualFold(part.Header.Get("Content-Transfer-Encoding"), "base64") {
				body = base64.NewDecoder(base64.StdEncoding, part) // as ansible-galaxy sends it (Python's email.mime)
			}
			if upl, err = h.svc.Blobs.Ingest(ctx, body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize}); err != nil {
				h.fail(w, err)
				return
			}
		case "sha256":
			b, _ := io.ReadAll(io.LimitReader(part, maxField))
			sum = strings.ToLower(strings.TrimSpace(string(b)))
		}
		_ = part.Close()
	}
	if upl == nil {
		h.fail(w, fmt.Errorf("%w: the upload has no \"file\" field", httpx.ErrBadRequest))
		return
	}
	if sum != "" && "sha256:"+sum != upl.Digest {
		h.fail(w, fmt.Errorf("%w: the archive's SHA-256 is %s, not %s", httpx.ErrBadRequest, strings.TrimPrefix(upl.Digest, "sha256:"), sum))
		return
	}
	c, version, deps, err := uploadedManifest(ctx, upl)
	if err == nil && filename != "" && path.Base(filename) != c.filename(version) {
		err = fmt.Errorf("the file is named %s, but its MANIFEST.json gives %s", path.Base(filename), c.filename(version))
	}
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	p := c.archivePath(version)
	if _, err := h.publisher(r, rp, p); err != nil {
		h.fail(w, err)
		return
	}
	b, _ := json.Marshal(meta{Dependencies: deps})
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same archive again: a retried publish
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s %s is already published with other content", artifact.ErrExists, c, version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/gzip",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: c.purl(version)},
			UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	id := strings.TrimPrefix(a.Digest, "sha256:")[:32]
	rec := importRecord{ID: id, Namespace: c.ns, Name: c.name, Version: version, Finished: time.Now().UTC()}
	if err := h.putJSON(ctx, target, importPath(id), rec); err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("collection uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	writeJSON(w, http.StatusAccepted, map[string]string{"task": h.apiURL(r, rp) + "v3/imports/collections/" + id + "/"})
}

func (h *handler) putJSON(ctx context.Context, rp *repo.Repository, p string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
	if err != nil {
		return err
	}
	defer u.Discard(ctx)
	_, err = h.svc.Artifacts.Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true,
		Internal: true})
	return err
}

// importTask reports a publish's outcome: done by the time the publish was answered.
func (h *handler) importTask(w http.ResponseWriter, r *http.Request, rp *repo.Repository, id string) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, "")
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		h.fail(w, fmt.Errorf("%w: import %s", httpx.ErrNotFound, id))
		return
	}
	a, err := h.svc.Artifacts.Get(ctx, target.ID, importPath(id))
	if err != nil {
		h.fail(w, err)
		return
	}
	var rec importRecord
	if b, err := h.read(ctx, a, maxField*4); err != nil || json.Unmarshal(b, &rec) != nil {
		h.fail(w, fmt.Errorf("import %s: unreadable record", id))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": rec.ID, "state": "completed", "created_at": stamp(rec.Finished),
		"started_at": stamp(rec.Finished), "finished_at": stamp(rec.Finished), "namespace": map[string]string{"name": rec.Namespace},
		"name": rec.Name, "version": rec.Version, "error": nil, "messages": []map[string]string{{"level": "INFO",
			"message": fmt.Sprintf("Collection %s.%s %s imported into %s", rec.Namespace, rec.Name, rec.Version, target.Name)}}})
}

// uploadedManifest reads an archive's MANIFEST.json (at its root): the collection, version and dependencies.
func uploadedManifest(ctx context.Context, upl *blob.Upload) (coll, string, map[string]string, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return coll{}, "", nil, err
	}
	defer func() { _ = rc.Close() }()
	b, err := readManifest(rc)
	if err != nil {
		return coll{}, "", nil, err
	}
	var m struct {
		CollectionInfo struct {
			Namespace    string            `json:"namespace"`
			Name         string            `json:"name"`
			Version      string            `json:"version"`
			Dependencies map[string]string `json:"dependencies"`
		} `json:"collection_info"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return coll{}, "", nil, fmt.Errorf("MANIFEST.json: %w", err)
	}
	ci := m.CollectionInfo
	c := coll{ci.Namespace, ci.Name}
	switch {
	case !nameRE.MatchString(c.ns) || !nameRE.MatchString(c.name):
		return coll{}, "", nil, errors.New("MANIFEST.json gives no valid namespace and name (lowercase letters, digits and underscores)")
	case !versionRE.MatchString(ci.Version):
		return coll{}, "", nil, errors.New("MANIFEST.json gives no valid version (a semantic version, such as 1.2.3)")
	}
	for dep := range ci.Dependencies {
		ns, name, ok := strings.Cut(dep, ".")
		if !ok || !nameRE.MatchString(ns) || !nameRE.MatchString(name) {
			return coll{}, "", nil, fmt.Errorf("MANIFEST.json: dependency %q is not <namespace>.<name>", dep)
		}
	}
	return c, ci.Version, ci.Dependencies, nil
}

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

// readManifest returns the MANIFEST.json at the root of a .tar.gz. The whole archive is read (within maxUnpacked),
// so one with two root manifests, which tools would read differently, is refused.
func readManifest(r io.Reader) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("the archive is not a .tar.gz")
	}
	tr := tar.NewReader(&capReader{r: zr, n: maxUnpacked})
	var manifest []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the archive is not a readable .tar.gz: %w", err)
		}
		if path.Clean(strings.TrimPrefix(hdr.Name, "./")) != "MANIFEST.json" {
			continue
		}
		if manifest != nil || hdr.Typeflag != tar.TypeReg {
			return nil, errors.New("the archive has more than one MANIFEST.json at its root")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxManifest+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxManifest {
			return nil, errors.New("MANIFEST.json is too large")
		}
		manifest = b
	}
	if manifest == nil {
		return nil, errors.New("the archive has no MANIFEST.json at its root (build it with ansible-galaxy collection build)")
	}
	return manifest, nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, c coll, version string) {
	ctx := r.Context()
	p := c.archivePath(version)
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

// hosts reports whether a local repository among members (or nested in virtual members) holds any version of a
// collection, whatever the caller may read: remote versions of it then stay hidden (dependency confusion).
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, c coll, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, m.ID, c.ns+"/"+c.name+"/", "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), c, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// resolve finds a version's archive in rp: stored, cached, or (for a remote) fetched. Through a virtual
// repository, a remote member never serves a collection a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, c coll, version string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := c.archivePath(version)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteArchive(ctx, rp, c, version)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), c, depth+1)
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
			a, err := h.resolve(r, m, c, version, depth+1, localOnly)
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
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, c coll, version string) {
	p := c.archivePath(version)
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, c, version, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/gzip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}
