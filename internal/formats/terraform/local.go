// SPDX-License-Identifier: Apache-2.0

package terraform

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

// providerMeta is a stored provider archive's metadata.
type providerMeta struct {
	Version   string   `json:"version"`
	OS        string   `json:"os"`
	Arch      string   `json:"arch"`
	Protocols []string `json:"protocols,omitempty"`
}

// moduleMeta is a module archive's metadata: for a remote's, the directory of the archive the module is in.
type moduleMeta struct {
	Subdir string `json:"subdir,omitempty"`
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local terraform repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}

// store runs the shared upload steps: authorization, ingest, a check of the body, and an immutable put at p.
func (h *handler) store(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p, contentType, purl string,
	check func(context.Context, *blob.Upload) ([]byte, error)) {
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
	meta, err := check(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same archive again: a retried upload
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s already exists with other content", artifact.ErrExists, p)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: contentType,
			Overwrite: target.Local.CanOverwrite(p), Metadata: meta, Package: &artifact.Package{PURL: purl},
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
	httpx.JSON(w, http.StatusCreated, map[string]string{"path": p})
}

func (h *handler) uploadModule(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m module, version, ext string) {
	p := "modules/" + m.path() + "/" + version + ext
	purl := "pkg:terraform/" + m.ns + "/" + m.name + "@" + version + "?system=" + m.system
	h.store(w, r, rp, p, contentTypeOf(ext), purl, func(ctx context.Context, upl *blob.Upload) ([]byte, error) {
		rc, err := upl.Open(ctx)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		br := bufio.NewReader(rc)
		head, _ := br.Peek(4)
		switch {
		case ext == ".tar.gz" && bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
			zr, err := gzip.NewReader(br)
			if err != nil {
				return nil, errors.New("not a gzip archive")
			}
			if _, err := io.CopyN(io.Discard, zr, 512); err != nil && !errors.Is(err, io.EOF) {
				return nil, errors.New("not a gzip archive")
			}
		case ext == ".zip" && bytes.HasPrefix(head, []byte("PK\x03\x04")):
		default:
			return nil, fmt.Errorf("the body is not a %s archive", ext)
		}
		return json.Marshal(moduleMeta{})
	})
}

func (h *handler) uploadProvider(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p provider, file string) {
	m := providerFileRE.FindStringSubmatch(file)
	if m == nil || m[1] != p.typ || !versionRE.MatchString(m[2]) {
		h.fail(w, fmt.Errorf("%w: upload terraform-provider-%s_<version>_<os>_<arch>.zip", httpx.ErrBadRequest, p.typ))
		return
	}
	var protocols []string
	if q := r.URL.Query().Get("protocols"); q != "" {
		for _, s := range strings.Split(q, ",") {
			if s = strings.TrimSpace(s); s != "" && len(s) <= 8 {
				protocols = append(protocols, s)
			}
		}
	}
	path := "providers/" + p.path() + "/" + file
	purl := "pkg:terraform/" + p.ns + "/" + p.typ + "@" + m[2] + "?registry=" + p.host + "&os=" + m[3] + "&arch=" + m[4]
	h.store(w, r, rp, path, "application/zip", purl, func(ctx context.Context, upl *blob.Upload) ([]byte, error) {
		if err := checkZip(ctx, upl); err != nil {
			return nil, err
		}
		return json.Marshal(providerMeta{Version: m[2], OS: m[3], Arch: m[4], Protocols: protocols})
	})
}

// checkZip checks that an upload is a zip archive (from a temporary copy: zip needs random access).
func checkZip(ctx context.Context, upl *blob.Upload) error {
	rc, err := upl.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp("", "stashyard-terraform-*.zip")
	if err != nil {
		return err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	n, err := io.Copy(tmp, rc)
	if err != nil {
		return err
	}
	_, err = unpack.OpenZip(tmp, n, unpack.MaxEntries)
	if errors.Is(err, unpack.ErrTooLarge) {
		return err
	}
	if err != nil {
		return errors.New("not a zip archive")
	}
	return nil
}

func contentTypeOf(ext string) string {
	if ext == ".zip" {
		return "application/zip"
	}
	return "application/gzip"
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

// hosts reports whether a local repository among members (or nested in virtual members) holds anything below
// prefix, whatever the caller may read: remote versions of the module or provider then stay hidden.
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, prefix string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, m.ID, prefix, "", 1)
			if err != nil || len(page) > 0 {
				return len(page) > 0, err
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), prefix, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// readable reports whether the caller may read p in every repository of chain.
func (h *handler) readable(r *http.Request, chain []*repo.Repository, p string) bool {
	for _, x := range chain {
		if !h.readsEverything(r, x) && h.svc.Auth.Authorize(r, x, p, auth.Read) != nil {
			return false
		}
	}
	return true
}
