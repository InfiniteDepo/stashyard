// SPDX-License-Identifier: Apache-2.0

package puppet

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // the Forge API gives a file's MD5 for clients that check no other sum; never trusted here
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
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// maxMetadataJSON caps metadata.json read from an archive.
	maxMetadataJSON = 1 << 20
	// maxJSONUpload caps a JSON publish ({"file": base64}), which is decoded in memory.
	maxJSONUpload = 128 << 20
)

// maxUnpacked caps how much of an archive is decompressed while it is read. A variable for tests.
var maxUnpacked int64 = 1 << 30

// meta is a stored file's metadata: the release's metadata.json, and the file's MD5, which the Forge API gives.
type meta struct {
	Metadata json.RawMessage `json:"metadata"`
	MD5      string          `json:"md5,omitempty"`
}

// dependency is a dependency as metadata.json gives it.
type dependency struct {
	Name               string `json:"name"`
	VersionRequirement string `json:"version_requirement,omitempty"`
}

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

// uploadBody returns the module file of a publish: a multipart "file" field, a JSON {"file": base64} as the
// puppet_forge gem (pdk release) sends it, or the file itself.
func uploadBody(r *http.Request, limit int64) (io.Reader, func(), error) {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch ct {
	case "multipart/form-data":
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
	case "application/json":
		capLimit := int64(maxJSONUpload)
		if limit > 0 {
			// Base64 makes 4 bytes of 3, Base64.encode64 adds a newline every 60 characters, and JSON escapes it as 2.
			capLimit = min(capLimit, limit/3*4*62/60+4096)
		}
		var body struct {
			File string `json:"file"`
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, capLimit+1))
		if err != nil {
			return nil, nil, err
		}
		if int64(len(b)) > capLimit {
			return nil, nil, fmt.Errorf("the JSON upload is larger than %d MiB", capLimit>>20)
		}
		if err := json.Unmarshal(b, &body); err != nil || body.File == "" {
			return nil, nil, errors.New(`expected {"file": "<the module, base64>"}`)
		}
		// Base64.encode64 breaks lines every 60 characters: the decoder skips the newlines.
		return base64.NewDecoder(base64.StdEncoding, strings.NewReader(body.File)), func() {}, nil
	}
	return r.Body, func() {}, nil
}

// upload stores a release published with POST /v3/releases, at <owner>/<name>/<owner>-<name>-<version>.tar.gz by
// what its metadata.json gives. A release is immutable unless local.allowOverwrite: the same file again succeeds (a
// retried publish), another is refused with 409.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, "")
	if err != nil {
		h.fail(w, err)
		return
	}
	body, done, err := uploadBody(r, target.Local.MaxUploadSize)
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
	m, version, md, sum, err := uploadedMetadata(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	p := m.archivePath(version)
	if _, err := h.publisher(r, rp, p); err != nil {
		h.fail(w, err)
		return
	}
	b, _ := json.Marshal(meta{Metadata: md, MD5: sum})
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same file again: a retried publish
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s is already published with other content", artifact.ErrExists, m.slug(version))
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/gzip",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: m.purl(version)},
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
	h.svc.Log.Info("module release published", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	writeJSON(w, http.StatusCreated, map[string]string{"uri": "/v3/releases/" + m.slug(version), "slug": m.slug(version),
		"file_uri": "/v3/files/" + m.filename(version)})
}

// uploadedMetadata reads an archive's metadata.json: the module, version and the compacted document, and the
// archive's MD5.
func uploadedMetadata(ctx context.Context, upl *blob.Upload) (mod, string, json.RawMessage, string, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return mod{}, "", nil, "", err
	}
	defer func() { _ = rc.Close() }()
	h := md5.New() //nolint:gosec // see the import
	b, err := readMetadata(io.TeeReader(rc, h))
	if err != nil {
		return mod{}, "", nil, "", err
	}
	if _, err := io.Copy(h, rc); err != nil {
		return mod{}, "", nil, "", err
	}
	m, version, md, err := parseMetadata(b)
	if err != nil {
		return mod{}, "", nil, "", err
	}
	return m, version, md, hex.EncodeToString(h.Sum(nil)), nil
}

// parseMetadata checks a metadata.json: a module name (<owner>-<name>), a semantic version, and dependencies that
// name modules. It returns the document compacted.
func parseMetadata(b []byte) (mod, string, json.RawMessage, error) {
	var md struct {
		Name         string       `json:"name"`
		Version      string       `json:"version"`
		Dependencies []dependency `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &md); err != nil {
		return mod{}, "", nil, fmt.Errorf("metadata.json: %w", err)
	}
	m, ok := parseModule(md.Name)
	switch {
	case !ok:
		return mod{}, "", nil, errors.New("metadata.json gives no valid name (<owner>-<name>: the owner letters and digits, the name lowercase letters, digits and underscores)")
	case !versionRE.MatchString(md.Version):
		return mod{}, "", nil, errors.New("metadata.json gives no valid version (a semantic version, such as 1.2.3)")
	}
	for _, d := range md.Dependencies {
		if _, ok := parseModule(d.Name); !ok {
			return mod{}, "", nil, fmt.Errorf("metadata.json: dependency %q is not <owner>-<name>", d.Name)
		}
	}
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		return mod{}, "", nil, fmt.Errorf("metadata.json: %w", err)
	}
	return m, md.Version, out.Bytes(), nil
}

// capReader fails once more than n bytes are read through it, and on every read after: io.ReadFull and io.CopyN
// drop an error that comes with the last bytes they need.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n < 0 {
		return 0, fmt.Errorf("the archive is larger than %d KiB unpacked", maxUnpacked>>10)
	}
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, fmt.Errorf("the archive is larger than %d KiB unpacked", maxUnpacked>>10)
	}
	return n, err
}

// readMetadata returns the metadata.json in the top directory of a module's .tar.gz (as puppet module build and
// pdk build make it: <owner>-<name>-<version>/metadata.json). The whole archive is read (within maxUnpacked), so one
// with two such files, which tools would read differently, is refused.
func readMetadata(r io.Reader) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("the module is not a .tar.gz")
	}
	tr := tar.NewReader(&capReader{r: zr, n: maxUnpacked})
	var md []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the module is not a readable .tar.gz: %w", err)
		}
		dir, file := path.Split(path.Clean(strings.TrimPrefix(hdr.Name, "./")))
		if file != "metadata.json" || dir == "" || strings.Contains(strings.TrimSuffix(dir, "/"), "/") {
			continue
		}
		if md != nil || hdr.Typeflag != tar.TypeReg {
			return nil, errors.New("the module has more than one metadata.json in a top directory")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxMetadataJSON+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxMetadataJSON {
			return nil, errors.New("metadata.json is too large")
		}
		md = b
	}
	if md == nil {
		return nil, errors.New("the module has no <module>/metadata.json (build it with pdk build or puppet module build)")
	}
	return md, nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod, version string) {
	ctx := r.Context()
	p := m.archivePath(version)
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

// hosts reports whether a local repository among members (or nested in virtual members) holds any release of a
// module, whatever the caller may read: remote releases of it then stay hidden (dependency confusion).
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, m mod, depth int) (bool, error) {
	for _, x := range members {
		switch x.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, x.ID, m.owner+"/"+m.name+"/", "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, x), m, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// resolve finds a release's file in rp: stored, cached, or (for a remote) fetched. Through a virtual repository, a
// remote member never serves a module a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, m mod, version string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := m.archivePath(version)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteArchive(ctx, rp, m, version)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), m, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, local := range []bool{true, false} {
			for _, x := range h.allMembers(ctx, rp) {
				if (x.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, x, p, auth.Read) != nil {
					continue
				}
				a, err := h.resolve(r, x, m, version, depth+1, localOnly)
				if err == nil {
					return a, nil
				}
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// download serves a release's file, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod, version string) {
	p := m.archivePath(version)
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, m, version, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/gzip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}
