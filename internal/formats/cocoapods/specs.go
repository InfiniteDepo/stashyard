// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// versionDoc marks a URL as a CocoaPods CDN source (any CocoaPods from 1.0 reads it).
const versionDoc = "---\nmin: 1.0.0\nlast: 1.0.0\nprefix_lengths:\n- 1\n- 1\n- 1\n"

func (h *handler) versionFile(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	text(w, []byte(versionDoc))
}

func text(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b) //nolint:gosec // G705: plain text, never sniffed.
}

// ver is a version a member lists, and whether it came from a local repository.
type ver struct {
	v     string
	local bool
}

// shardVersions returns the pods of a shard in rp and their versions that the caller may read. Through a virtual
// repository the members' versions are merged (locals first, a version listed once); remote versions of a pod
// that a local member (at any depth) hosts are left out, whatever the caller may read.
func (h *handler) shardVersions(r *http.Request, rp *repo.Repository, sh string, depth int, chain []*repo.Repository) (map[string][]ver, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	out := map[string][]ver{}
	switch rp.Kind {
	case repo.Local:
		pods, err := h.localVersions(ctx, rp, func(name string) bool { return shard(name) == sh })
		if err != nil {
			return nil, err
		}
		for name, versions := range pods {
			for v, p := range versions {
				if h.readable(r, chain, p) {
					out[name] = append(out[name], ver{v, true})
				}
			}
		}
	case repo.Remote:
		got, err := h.remoteVersions(ctx, rp, sh)
		if err != nil {
			return nil, err
		}
		for name, versions := range got {
			for _, v := range versions {
				if h.readable(r, chain, name+"/"+v+"/"+remoteArchiveName(name, v)) {
					out[name] = append(out[name], ver{v, false})
				}
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return out, nil
		}
		members := h.allMembers(ctx, rp)
		hosted := map[string]bool{}
		var firstErr error
		for _, mem := range members {
			got, err := h.shardVersions(r, mem, sh, depth+1, chain)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for name, versions := range got {
				for _, x := range versions {
					if !x.local {
						known, ok := hosted[name]
						if !ok {
							if known, err = h.hosts(ctx, members, name, depth+1); err != nil {
								return nil, err
							}
							hosted[name] = known
						}
						if known {
							continue
						}
					}
					if !slices.ContainsFunc(out[name], func(y ver) bool { return y.v == x.v }) {
						out[name] = append(out[name], x)
					}
				}
			}
		}
		if len(out) == 0 && firstErr != nil {
			return nil, firstErr
		}
	}
	return out, nil
}

func (h *handler) shardFile(w http.ResponseWriter, r *http.Request, rp *repo.Repository, sh string) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	got, err := h.shardVersions(r, rp, sh, 0, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	names := make([]string, 0, len(got))
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		b.WriteString(n)
		for _, x := range got[n] {
			b.WriteString("/" + x.v)
		}
		b.WriteByte('\n')
	}
	text(w, b.Bytes())
}

// source is where a served podspec points its source: an uploaded archive (with its SHA-256) or a remote's cached
// archive (with the source keys the podspec gives it); neither for a source the server does not serve.
type source struct {
	file   string
	sha256 string
	keep   map[string]json.RawMessage
}

// findPodspec returns a version's podspec from rp and where its source is served: through a virtual repository,
// from the first member that has it, never from a remote for a pod a local member hosts (localOnly carries that
// into nested virtual repositories).
func (h *handler) findPodspec(r *http.Request, rp *repo.Repository, name, version string, depth int, localOnly bool, chain []*repo.Repository) (json.RawMessage, source, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	switch rp.Kind {
	case repo.Local:
		p, err := h.localPod(ctx, rp, name, version)
		if err != nil {
			return nil, source{}, err
		}
		if !h.readable(r, chain, p.a.Path) {
			break
		}
		f := strings.TrimPrefix(p.a.Path, name+"/"+version+"/")
		return p.spec, source{file: f, sha256: strings.TrimPrefix(p.a.Digest, "sha256:")}, nil
	case repo.Remote:
		if localOnly || !h.readable(r, chain, name+"/"+version+"/"+remoteArchiveName(name, version)) {
			break
		}
		spec, err := h.remotePodspec(ctx, rp, name, version)
		if err != nil {
			return nil, source{}, err
		}
		var src source
		if rs, ok := h.servedSource(ctx, rp, name, version, spec); ok {
			src = source{file: rs.file, keep: rs.keep}
		}
		return spec, src, nil
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
		if err != nil {
			return nil, source{}, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if (localOnly || hosted) && mem.Kind == repo.Remote {
				continue
			}
			spec, src, err := h.findPodspec(r, mem, name, version, depth+1, localOnly || hosted, chain)
			if err == nil {
				return spec, src, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, source{}, firstErr
		}
	}
	return nil, source{}, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, name, version)
}

func (h *handler) podspec(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	spec, src, err := h.findPodspec(r, rp, name, version, 0, false, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	if src.file != "" {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(spec, &obj); err != nil {
			h.fail(w, err)
			return
		}
		s := map[string]json.RawMessage{}
		for k, v := range src.keep {
			s[k] = v
		}
		s["http"], _ = json.Marshal(h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name + "/pods/" + name + "/" + version + "/" + src.file)
		if src.sha256 != "" {
			s["sha256"], _ = json.Marshal(src.sha256)
		}
		obj["source"], _ = json.Marshal(s)
		if spec, err = json.Marshal(obj); err != nil {
			h.fail(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(spec) // #nosec G705 -- a JSON document, served as application/json
}

// resolveArchive returns a version's source archive from rp: through a virtual repository, from the first member
// that has it.
func (h *handler) resolveArchive(r *http.Request, rp *repo.Repository, name, version, file string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := name + "/" + version + "/" + file
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			break
		}
		return h.remoteArchive(ctx, rp, name, version, file)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if ((localOnly || hosted) && mem.Kind == repo.Remote) || h.svc.Auth.Authorize(r, mem, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolveArchive(r, mem, name, version, file, depth+1, localOnly || hosted)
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
	}
	return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
}

func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version, file string) {
	if err := h.svc.Auth.Authorize(r, rp, name+"/"+version+"/"+file, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolveArchive(r, rp, name, version, file, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = contentTypeOf(file)
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// lines returns the lines of rp's file (all_pods.txt or deprecated_podspecs.txt), merged through a virtual
// repository; a local repository lists its pod names in all_pods.txt and deprecates nothing.
func (h *handler) lines(r *http.Request, rp *repo.Repository, file string, depth int, chain []*repo.Repository) ([]string, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	var out []string
	switch rp.Kind {
	case repo.Local:
		if file != "all_pods.txt" {
			return nil, nil
		}
		pods, err := h.localVersions(ctx, rp, func(string) bool { return true })
		if err != nil {
			return nil, err
		}
		for name, versions := range pods {
			for _, p := range versions {
				if h.readable(r, chain, p) {
					out = append(out, name)
					break
				}
			}
		}
	case repo.Remote:
		b, err := h.remoteText(ctx, rp, file)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
		for sc.Scan() {
			if line := strings.TrimSpace(sc.Text()); line != "" {
				out = append(out, line)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		seen := map[string]bool{}
		for _, mem := range h.allMembers(ctx, rp) {
			got, err := h.lines(r, mem, file, depth+1, chain)
			if err != nil {
				return nil, err
			}
			for _, l := range got {
				if !seen[l] {
					seen[l] = true
					out = append(out, l)
				}
			}
		}
	}
	return out, nil
}

func (h *handler) allPods(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	h.serveLines(w, r, rp, "all_pods.txt")
}

func (h *handler) deprecated(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	h.serveLines(w, r, rp, "deprecated_podspecs.txt")
}

func (h *handler) serveLines(w http.ResponseWriter, r *http.Request, rp *repo.Repository, file string) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	got, err := h.lines(r, rp, file, 0, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	sort.Strings(got)
	var b bytes.Buffer
	for _, l := range got {
		b.WriteString(l + "\n")
	}
	text(w, b.Bytes())
}
