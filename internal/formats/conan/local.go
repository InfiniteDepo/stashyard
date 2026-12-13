// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxInfo caps a conaninfo.txt read for a package search.
const maxInfo = 1 << 20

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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local conan repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}

func contentTypeOf(file string) string {
	switch path.Ext(file) {
	case ".tgz":
		return "application/gzip"
	case ".txt", ".py":
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

// upload stores one file of a recipe or package revision. Files are immutable unless local.allowOverwrite: the same
// content again succeeds (a retried upload), other content is refused with 409.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, s scope, file string) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	p := s.dir() + file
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
	if strings.EqualFold(r.Header.Get("X-Checksum-Deploy"), "true") {
		// A deploy by checksum alone (no body): the server keeps no SHA-1 index, so Conan sends the file.
		h.fail(w, fmt.Errorf("%w: deploy the file's content", httpx.ErrNotFound))
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same file again: a retried upload
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s already exists with other content", artifact.ErrExists, p)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		if err != nil && file != manifest && (!target.Local.CanOverwrite(p) || !target.Local.CanOverwrite(s.dir()+manifest)) {
			// A completed revision (its manifest stored) takes no new files, unless both the file and the
			// revision's manifest may be overwritten: adding a file changes the revision.
			if _, merr := h.svc.Artifacts.Get(ctx, target.ID, s.dir()+manifest); merr == nil {
				return fmt.Errorf("%w: %s is complete; a new file changes the revision", artifact.ErrExists, s.dir())
			} else if !errors.Is(merr, artifact.ErrNotFound) {
				return merr
			}
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: contentTypeOf(file),
			Overwrite: target.Local.CanOverwrite(p), Package: &artifact.Package{PURL: s.purl()}, UploadedBy: h.svc.Auth.Actor(r)})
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
	w.WriteHeader(http.StatusCreated)
}

// deleteTree deletes every file below prefix (a reference, a revision, its packages, or a package revision) from
// the local repository uploads go to. Each file must be deletable by the caller; none is deleted otherwise.
func (h *handler) deleteTree(w http.ResponseWriter, r *http.Request, rp *repo.Repository, prefix string) {
	ctx := r.Context()
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, prefix, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	items, err := h.listAll(ctx, target.ID, prefix)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(items) == 0 {
		h.fail(w, fmt.Errorf("%w: %s", artifact.ErrNotFound, prefix))
		return
	}
	for _, a := range items {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, a.Path, auth.Delete); err != nil {
				h.fail(w, err)
				return
			}
		}
	}
	for _, a := range items {
		if err := h.svc.Artifacts.Delete(ctx, target.ID, a.Path); err != nil && !errors.Is(err, artifact.ErrNotFound) {
			h.fail(w, err)
			return
		}
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+prefix, true, map[string]any{"files": len(items)})
	w.WriteHeader(http.StatusOK)
}

// localRevisions returns a local repository's revisions in v that the caller may read: those with a manifest.
func (h *handler) localRevisions(r *http.Request, rp *repo.Repository, v revs, chain []*repo.Repository) ([]revision, error) {
	prefix, tail := v.prefix()
	items, err := h.listAll(r.Context(), rp.ID, prefix)
	if err != nil {
		return nil, err
	}
	var out []revision
	for _, a := range items {
		rev, ok := strings.CutSuffix(strings.TrimPrefix(a.Path, prefix), tail)
		if !ok || !revRE.MatchString(rev) || !h.readable(r, chain, a.Path) {
			continue
		}
		out = append(out, revision{Revision: rev, t: a.CreatedAt})
	}
	return out, nil
}

// localFiles returns the names of a local repository's files in s, once s is complete (its manifest stored).
func (h *handler) localFiles(ctx context.Context, rp *repo.Repository, s scope) ([]string, error) {
	items, err := h.listAll(ctx, rp.ID, s.dir())
	if err != nil {
		return nil, err
	}
	var out []string
	complete := false
	for _, a := range items {
		name := strings.TrimPrefix(a.Path, s.dir())
		if strings.Contains(name, "/") {
			continue
		}
		complete = complete || name == manifest
		out = append(out, name)
	}
	if !complete {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, s.dir())
	}
	return out, nil
}

// localPackages returns the packages of a local recipe revision the caller may read, each with its newest package
// revision's conaninfo.txt, as a package search answers.
func (h *handler) localPackages(r *http.Request, rp *repo.Repository, s scope, chain []*repo.Repository) (map[string]packageInfo, error) {
	ctx := r.Context()
	prefix := s.ref.path() + "/" + s.rrev + "/package/"
	items, err := h.listAll(ctx, rp.ID, prefix)
	if err != nil {
		return nil, err
	}
	newest := map[string]*artifact.Artifact{} // package ID: its newest revision's manifest
	for _, a := range items {
		parts := strings.Split(strings.TrimPrefix(a.Path, prefix), "/")
		if len(parts) != 3 || parts[2] != manifest || !h.readable(r, chain, a.Path) {
			continue
		}
		if n := newest[parts[0]]; n == nil || a.CreatedAt.After(n.CreatedAt) {
			newest[parts[0]] = a
		}
	}
	out := map[string]packageInfo{}
	for pkgid, m := range newest {
		info := packageInfo{Settings: map[string]string{}, Options: map[string]string{}, Requires: []string{}}
		if a, err := h.svc.Artifacts.Get(ctx, rp.ID, path.Dir(m.Path)+"/conaninfo.txt"); err == nil {
			b, err := h.read(ctx, a, maxInfo)
			if err != nil {
				return nil, err
			}
			info = parseInfo(string(b))
		}
		out[pkgid] = info
	}
	return out, nil
}

// packageInfo is a package's settings, options and requirements, from its conaninfo.txt.
type packageInfo struct {
	Settings map[string]string `json:"settings"`
	Options  map[string]string `json:"options"`
	Requires []string          `json:"requires"`
	Content  string            `json:"content,omitempty"`
}

// parseInfo reads a conaninfo.txt: [settings] and [options] hold key=value lines, [requires] one reference a line.
func parseInfo(s string) packageInfo {
	info := packageInfo{Settings: map[string]string{}, Options: map[string]string{}, Requires: []string{}, Content: s}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = line[1 : len(line)-1]
		case section == "requires":
			info.Requires = append(info.Requires, line)
		case section == "settings" || section == "options":
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			if section == "settings" {
				info.Settings[strings.TrimSpace(k)] = strings.TrimSpace(v)
			} else {
				info.Options[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return info
}

// localReferences returns the references stored in a local repository that the caller may read.
func (h *handler) localReferences(r *http.Request, rp *repo.Repository, chain []*repo.Repository) ([]ref, error) {
	items, err := h.listAll(r.Context(), rp.ID, "")
	if err != nil {
		return nil, err
	}
	seen := map[ref]bool{}
	var out []ref
	for _, a := range items {
		parts := strings.Split(a.Path, "/")
		if len(parts) != 7 || parts[5] != "export" || parts[6] != manifest || !h.readable(r, chain, a.Path) {
			continue
		}
		f := ref{name: parts[0], version: parts[1], user: parts[2], channel: parts[3]}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, nil
}

// hosts reports whether a local repository among members (or nested in virtual members) holds a recipe named name,
// whatever the caller may read: remote recipes of that name then stay hidden.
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

// timeLayout is how revision times are written (as Artifactory writes them, which Conan reads).
const timeLayout = "2006-01-02T15:04:05.000-0700"

func parseTime(s string) time.Time {
	for _, l := range []string{timeLayout, time.RFC3339Nano, "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05.999999"} {
		if t, err := time.Parse(l, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
