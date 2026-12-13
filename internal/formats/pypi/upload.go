// SPDX-License-Identifier: Apache-2.0

package pypi

import (
	"crypto/md5" // #nosec G501 -- twine's md5_digest field, checked when sent; not used for security
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"

	"golang.org/x/crypto/blake2b"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxField caps a form field other than the file (the description can be long).
const maxField = 1 << 20

// maxFields caps the size of all form fields together.
const maxFields = 8 << 20

// upload handles the legacy upload API that twine and other tools use: a multipart form with the file in
// "content" and the core metadata as fields. The file streams to storage as the request is read.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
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
	// Deploying somewhere in both repositories is needed before the body is read; the project's own folder is
	// checked once its name is known.
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, "", auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	mr, err := r.MultipartReader()
	if err != nil {
		h.fail(w, fmt.Errorf("%w: expected a multipart form upload", httpx.ErrBadRequest))
		return
	}
	fields := map[string]string{}
	var upl *blob.Upload
	var file string
	var md5Sum, blakeSum []byte
	defer func() {
		if upl != nil {
			upl.Discard(ctx)
		}
	}()
	total := 0
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			h.fail(w, fmt.Errorf("%w: reading the form: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
			return
		}
		name := part.FormName()
		if name == "content" {
			if upl != nil {
				h.fail(w, fmt.Errorf("%w: one file per upload", httpx.ErrBadRequest))
				return
			}
			file = part.FileName()
			if !validFile(file) {
				h.fail(w, fmt.Errorf("%w: invalid file name %q", httpx.ErrBadRequest, file))
				return
			}
			blake, _ := blake2b.New256(nil)
			upl, err = h.svc.Blobs.Ingest(ctx, part, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize,
				Checksums: []blob.Checksum{{Name: "md5", New: newMD5, Out: &md5Sum},
					{Name: "blake2_256", New: func() hash.Hash { return blake }, Out: &blakeSum}}})
			if err != nil {
				h.fail(w, err)
				return
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(part, maxField+1))
		if err != nil {
			h.fail(w, err)
			return
		}
		total += len(b)
		if len(b) > maxField || total > maxFields {
			h.fail(w, fmt.Errorf("%w: form field %s is too large", blob.ErrTooLarge, name))
			return
		}
		if _, dup := fields[name]; !dup { // repeated fields (classifiers) keep the first value; only a few are used
			fields[name] = string(b)
		}
	}
	if a := fields[":action"]; a != "file_upload" {
		h.fail(w, fmt.Errorf("%w: unsupported :action %q", httpx.ErrBadRequest, a))
		return
	}
	if upl == nil {
		h.fail(w, fmt.Errorf("%w: no file in the content field", httpx.ErrBadRequest))
		return
	}
	name, version := fields["name"], strings.TrimSpace(fields["version"])
	if !validProject(name) || version == "" || len(version) > 128 || strings.ContainsAny(version, "/ \t\r\n") {
		h.fail(w, fmt.Errorf("%w: the form needs a valid name and version", httpx.ErrBadRequest))
		return
	}
	project := normalize(name)
	canonical, ok := canonicalVersion(version)
	if !ok {
		h.fail(w, fmt.Errorf("%w: %q is not a PEP 440 version", httpx.ErrBadRequest, version))
		return
	}
	fileVersion, ok := versionOf(project, file)
	if ok {
		fileVersion, ok = canonicalVersion(fileVersion)
	}
	if !ok || fileVersion != canonical {
		h.fail(w, fmt.Errorf("%w: %s is not a distribution file of %s %s", httpx.ErrBadRequest, file, name, version))
		return
	}
	version = canonical
	for field, got := range map[string]string{"sha256_digest": strings.TrimPrefix(upl.Digest, "sha256:"),
		"md5_digest": hex.EncodeToString(md5Sum), "blake2_256_digest": hex.EncodeToString(blakeSum)} {
		if want := strings.ToLower(strings.TrimSpace(fields[field])); want != "" && want != got {
			h.fail(w, fmt.Errorf("%w: %s does not match the uploaded file", httpx.ErrBadRequest, field))
			return
		}
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, project, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	meta, err := json.Marshal(fileMeta{Version: version, RequiresPython: fields["requires_python"],
		Summary: truncate(fields["summary"], 512), License: truncate(firstLine(fields["license"]), 256)})
	if err != nil {
		h.fail(w, err)
		return
	}
	p := project + "/" + file
	var licenses []string
	if l := strings.TrimSpace(fields["license_expression"]); l != "" && len(l) <= 64 && !strings.ContainsAny(l, " \t\r\n") {
		licenses = []string{l}
	}
	digest := upl.Digest
	a, err := h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{
		ContentType: "application/octet-stream", Overwrite: target.Local.CanOverwrite(p), Metadata: meta,
		Package: &artifact.Package{PURL: purlOf(project, version), Licenses: licenses}, UploadedBy: h.svc.Auth.Actor(r)})
	upl = nil
	if errors.Is(err, artifact.ErrExists) {
		if old, gerr := h.svc.Artifacts.Get(ctx, target.ID, p); gerr == nil && old.Digest == digest {
			w.WriteHeader(http.StatusOK) // the same file again: a retried upload
			return
		}
		// twine --skip-existing recognises a 409 or a 400 that says the file already exists.
		err = fmt.Errorf("%w: File already exists: %s", artifact.ErrExists, file)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("distribution uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	w.WriteHeader(http.StatusOK)
}

func newMD5() hash.Hash { return md5.New() } // #nosec G401 -- see the import

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l)
}

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		target, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		rp = target
	}
	if rp.Kind != repo.Local || rp.Format != Name {
		return nil, fmt.Errorf("%w: %s is a %s repository", httpx.ErrMethod, rp.Name, rp.Kind)
	}
	return rp, nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, project, file string) {
	if !validProject(project) || normalize(project) != project || !validFile(file) {
		h.fail(w, fmt.Errorf("%w: %s/%s", httpx.ErrNotFound, project, file))
		return
	}
	if err := h.authorize(r, rp, project, auth.Delete); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind != repo.Local {
		h.fail(w, fmt.Errorf("%w: delete from the local repository instead", httpx.ErrMethod))
		return
	}
	p := project + "/" + file
	if err := h.svc.Artifacts.Delete(r.Context(), rp.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Log.Info("artifact deleted", "repo", rp.Name, "path", p)
	h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}
