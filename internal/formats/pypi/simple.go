// SPDX-License-Identifier: Apache-2.0

package pypi

import (
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

const (
	typeSimpleJSON = "application/vnd.pypi.simple.v1+json"
	typeSimpleHTML = "application/vnd.pypi.simple.v1+html"
)

// distFile is a distribution file of a project, as index pages list it.
type distFile struct {
	Filename       string     `json:"filename"`
	Version        string     `json:"version"`
	SHA256         string     `json:"sha256,omitempty"`
	RequiresPython string     `json:"requiresPython,omitempty"`
	Yanked         bool       `json:"yanked,omitempty"`
	YankedReason   string     `json:"yankedReason,omitempty"`
	Size           int64      `json:"size,omitempty"`
	UploadTime     *time.Time `json:"uploadTime,omitempty"`
	// URL is where a remote's upstream serves the file (cached pages only).
	URL string `json:"url,omitempty"`
	// BadHash is set when the upstream lists the file with a malformed sha256 (cached pages only): it is not fetched.
	BadHash bool `json:"badHash,omitempty"`
	// Summary and License come from uploads, for the JSON API.
	Summary string `json:"summary,omitempty"`
	License string `json:"license,omitempty"`
}

// fileMeta is what a stored distribution keeps as artifact metadata.
type fileMeta struct {
	Version        string `json:"version"`
	RequiresPython string `json:"requiresPython,omitempty"`
	Summary        string `json:"summary,omitempty"`
	License        string `json:"license,omitempty"`
	Yanked         bool   `json:"yanked,omitempty"`
	YankedReason   string `json:"yankedReason,omitempty"`
}

// localFiles lists a local project's distributions.
func (h *handler) localFiles(r *http.Request, rp *repo.Repository, project string) ([]distFile, error) {
	var out []distFile
	after := ""
	for {
		page, err := h.svc.Artifacts.ListAt(r.Context(), rp.ID, project+"/", 1, after, 1000)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			out = append(out, fileOf(project, a))
		}
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

func fileOf(project string, a *artifact.Artifact) distFile {
	var m fileMeta
	_ = json.Unmarshal(a.Metadata, &m)
	name := a.Path[strings.LastIndexByte(a.Path, '/')+1:]
	if m.Version == "" {
		m.Version, _ = versionOf(project, name)
		m.Version, _ = canonicalVersion(m.Version)
	}
	t := a.CreatedAt
	return distFile{Filename: name, Version: m.Version, SHA256: strings.TrimPrefix(a.Digest, "sha256:"),
		RequiresPython: m.RequiresPython, Yanked: m.Yanked, YankedReason: m.YankedReason, Size: a.Size, UploadTime: &t,
		Summary: m.Summary, License: m.License}
}

// files returns a project's distributions in rp: stored, from the upstream's page, or merged across members (the
// first member that has a file name wins). With localOnly, remote members are skipped: the project is hosted in
// a local member, so an upstream must not add files to it (dependency confusion).
func (h *handler) files(r *http.Request, rp *repo.Repository, project string, depth int, localOnly bool) ([]distFile, error) {
	switch rp.Kind {
	case repo.Local:
		return h.localFiles(r, rp, project)
	case repo.Remote:
		if localOnly {
			return nil, nil
		}
		doc, err := h.remoteDoc(r.Context(), rp, project)
		if err != nil {
			return nil, err
		}
		return doc.Files, nil
	case repo.Virtual:
		members, err := h.members(r, rp, project, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(r.Context(), h.allMembers(r.Context(), rp), project, depth+1); err != nil {
				return nil, err
			}
		}
		seen := map[string]bool{}
		var out []distFile
		var firstErr error
		found := false
		for _, m := range members {
			fs, err := h.files(r, m, project, depth+1, localOnly)
			if err != nil {
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			found = found || len(fs) > 0
			for _, f := range fs {
				if !seen[f.Filename] {
					seen[f.Filename] = true
					out = append(out, f)
				}
			}
		}
		if !found && firstErr != nil {
			return nil, firstErr
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// wantsJSON reports whether the client asked for the PEP 691 JSON form (pip and uv do; browsers do not).
func wantsJSON(r *http.Request) bool {
	if f := r.URL.Query().Get("format"); f != "" {
		// An unescaped "+" in the query string reads as a space.
		return f == typeSimpleJSON || f == strings.ReplaceAll(typeSimpleJSON, "+", " ")
	}
	accept := r.Header.Get("Accept")
	j, hq := -1.0, -1.0
	for part := range strings.SplitSeq(accept, ",") {
		mt, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			_, _ = fmt.Sscanf(v, "%g", &q)
		}
		switch strings.TrimSpace(mt) {
		case typeSimpleJSON:
			j = max(j, q)
		case typeSimpleHTML, "text/html":
			hq = max(hq, q)
		}
	}
	return j > 0 && j >= hq
}

func (h *handler) project(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	if !validProject(name) {
		h.fail(w, fmt.Errorf("%w: invalid project name", httpx.ErrNotFound))
		return
	}
	project := normalize(name)
	if project != name {
		// PEP 503: redirect to the normalized name.
		// Relative, as the handler does not know its mount path: from .../simple/My_Lib/ or .../simple/My_Lib.
		loc := "../" + project + "/"
		if !strings.HasSuffix(r.URL.Path, "/") {
			loc = "./" + project + "/"
		}
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusMovedPermanently)
		return
	}
	if err := h.authorize(r, rp, project, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	fs, err := h.files(r, rp, project, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(fs) == 0 {
		h.fail(w, fmt.Errorf("%w: project %s", httpx.ErrNotFound, project))
		return
	}
	slices.SortFunc(fs, func(a, b distFile) int { return strings.Compare(a.Filename, b.Filename) })
	base := h.svc.BaseURL(r) + "/" + Name + "/" + url.PathEscape(rp.Name) + "/packages/" + project + "/"
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	w.Header().Add("Vary", "Accept")
	if wantsJSON(r) {
		writeSimpleJSON(w, r, project, fs, base)
		return
	}
	writeSimpleHTML(w, r, project, fs, base)
}

func writeSimpleJSON(w http.ResponseWriter, r *http.Request, project string, fs []distFile, base string) {
	type jsonFile struct {
		Filename       string            `json:"filename"`
		URL            string            `json:"url"`
		Hashes         map[string]string `json:"hashes"`
		RequiresPython string            `json:"requires-python,omitempty"`
		Yanked         any               `json:"yanked"`
		Size           int64             `json:"size,omitempty"`
		UploadTime     string            `json:"upload-time,omitempty"`
	}
	doc := struct {
		Meta     map[string]string `json:"meta"`
		Name     string            `json:"name"`
		Files    []jsonFile        `json:"files"`
		Versions []string          `json:"versions"`
	}{Meta: map[string]string{"api-version": "1.1"}, Name: project, Files: []jsonFile{}}
	versions := map[string]bool{}
	for _, f := range fs {
		jf := jsonFile{Filename: f.Filename, URL: base + url.PathEscape(f.Filename), Hashes: map[string]string{},
			RequiresPython: f.RequiresPython, Yanked: false, Size: f.Size}
		if f.SHA256 != "" {
			jf.Hashes["sha256"] = f.SHA256
		}
		if f.Yanked {
			jf.Yanked = true
			if f.YankedReason != "" {
				jf.Yanked = f.YankedReason
			}
		}
		if f.UploadTime != nil {
			jf.UploadTime = f.UploadTime.UTC().Format("2006-01-02T15:04:05.000000Z")
		}
		doc.Files = append(doc.Files, jf)
		if f.Version != "" && !versions[f.Version] {
			versions[f.Version] = true
			doc.Versions = append(doc.Versions, f.Version)
		}
	}
	sortVersions(doc.Versions)
	if doc.Versions == nil {
		doc.Versions = []string{}
	}
	writeJSON(w, r, typeSimpleJSON, doc)
}

func writeSimpleHTML(w http.ResponseWriter, r *http.Request, project string, fs []distFile, base string) {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\">")
	fmt.Fprintf(&b, "<title>Links for %s</title></head><body><h1>Links for %s</h1>\n", html.EscapeString(project),
		html.EscapeString(project))
	for _, f := range fs {
		href := base + url.PathEscape(f.Filename)
		if f.SHA256 != "" {
			href += "#sha256=" + f.SHA256
		}
		fmt.Fprintf(&b, `<a href="%s"`, html.EscapeString(href))
		if f.RequiresPython != "" {
			fmt.Fprintf(&b, ` data-requires-python="%s"`, html.EscapeString(f.RequiresPython))
		}
		if f.Yanked {
			fmt.Fprintf(&b, ` data-yanked="%s"`, html.EscapeString(f.YankedReason))
		}
		fmt.Fprintf(&b, ">%s</a><br>\n", html.EscapeString(f.Filename))
	}
	b.WriteString("</body></html>\n")
	writeHTML(w, r, b.String())
}

func writeHTML(w http.ResponseWriter, r *http.Request, body string) {
	w.Header().Set("Content-Type", typeSimpleHTML)
	// Index pages are served from the portal's origin: names are escaped, and the sandbox runs no script anyway.
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body)) // #nosec G705 -- every interpolated value is HTML-escaped
	}
}

func writeJSON(w http.ResponseWriter, r *http.Request, contentType string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, httpx.Message(w, slog.Default(), http.StatusInternalServerError, err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) // #nosec G705 -- JSON
	}
}

// index lists the projects of a repository: stored ones, and for remotes those cached.
func (h *handler) index(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	names := map[string]bool{}
	if err := h.projects(r, rp, names, 0); err != nil {
		h.fail(w, err)
		return
	}
	list := make([]string, 0, len(names))
	for n := range names {
		if h.authorize(r, rp, n, auth.Read) == nil {
			list = append(list, n)
		}
	}
	slices.Sort(list)
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	w.Header().Add("Vary", "Accept")
	if wantsJSON(r) {
		type project struct {
			Name string `json:"name"`
		}
		doc := struct {
			Meta     map[string]string `json:"meta"`
			Projects []project         `json:"projects"`
		}{Meta: map[string]string{"api-version": "1.1"}, Projects: []project{}}
		for _, n := range list {
			doc.Projects = append(doc.Projects, project{n})
		}
		writeJSON(w, r, typeSimpleJSON, doc)
		return
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\">" +
		"<title>Simple index</title></head><body>\n")
	for _, n := range list {
		fmt.Fprintf(&b, "<a href=\"%s/\">%s</a><br>\n", html.EscapeString(url.PathEscape(n)), html.EscapeString(n))
	}
	b.WriteString("</body></html>\n")
	writeHTML(w, r, b.String())
}

// projects adds the names of rp's projects the caller may read to names; through a virtual repository, the
// caller must be able to read the project in each repository along the way.
func (h *handler) projects(r *http.Request, rp *repo.Repository, names map[string]bool, depth int) error {
	found := map[string]bool{}
	switch rp.Kind {
	case repo.Local, repo.Remote:
		entries, err := h.svc.Artifacts.Tree(r.Context(), rp.ID, "", 100000)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Folder {
				found[e.Name] = true
			}
		}
	case repo.Virtual:
		members, err := h.members(r, rp, "", depth)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := h.projects(r, m, found, depth+1); err != nil {
				return err
			}
		}
	}
	all := h.readsEverything(r, rp)
	for n := range found {
		if all || h.authorize(r, rp, n, auth.Read) == nil {
			names[n] = true
		}
	}
	return nil
}

func sortVersions(vs []string) {
	slices.SortStableFunc(vs, func(a, b string) int {
		if c, ok := vuln.CompareVersions("PyPI", a, b); ok {
			return c
		}
		return strings.Compare(a, b)
	})
}

// download serves a distribution. The file must be listed for the project in the repository asked for, so a
// virtual repository serves only what its index shows.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, project, file string) {
	if !validProject(project) || normalize(project) != project || !validFile(file) {
		h.fail(w, fmt.Errorf("%w: %s/%s", httpx.ErrNotFound, project, file))
		return
	}
	if err := h.authorize(r, rp, project, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, project, file, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// resolve finds a distribution, fetching it from the upstream for remote repositories.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, project, file string, depth int, localOnly bool) (*artifact.Artifact, error) {
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(r.Context(), rp.ID, project+"/"+file)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, file)
		}
		return h.remoteFile(r.Context(), rp, project, file)
	case repo.Virtual:
		members, err := h.members(r, rp, project, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(r.Context(), h.allMembers(r.Context(), rp), project, depth+1); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, m := range members {
			a, err := h.resolve(r, m, project, file, depth+1, localOnly)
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
		return nil, fmt.Errorf("%w: %s/%s", artifact.ErrNotFound, project, file)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// jsonAPI answers the JSON API (pypi.org/pypi/<project>/json) from the project's files.
func (h *handler) jsonAPI(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	if !validProject(name) {
		h.fail(w, fmt.Errorf("%w: invalid project name", httpx.ErrNotFound))
		return
	}
	project, asked := normalize(name), version
	if err := h.authorize(r, rp, project, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	fs, err := h.files(r, rp, project, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	type jsonFile struct {
		Filename       string            `json:"filename"`
		URL            string            `json:"url"`
		Digests        map[string]string `json:"digests"`
		RequiresPython *string           `json:"requires_python"`
		Size           int64             `json:"size"`
		UploadTime     string            `json:"upload_time_iso_8601,omitempty"`
		PackageType    string            `json:"packagetype"`
		Yanked         bool              `json:"yanked"`
		YankedReason   *string           `json:"yanked_reason"`
	}
	base := h.svc.BaseURL(r) + "/" + Name + "/" + url.PathEscape(rp.Name) + "/packages/" + project + "/"
	releases := map[string][]jsonFile{}
	var versions []string
	for _, f := range fs {
		if f.Version == "" {
			continue
		}
		jf := jsonFile{Filename: f.Filename, URL: base + url.PathEscape(f.Filename), Digests: map[string]string{},
			Size: f.Size, PackageType: packageType(f.Filename), Yanked: f.Yanked}
		if f.SHA256 != "" {
			jf.Digests["sha256"] = f.SHA256
		}
		if f.RequiresPython != "" {
			rq := f.RequiresPython
			jf.RequiresPython = &rq
		}
		if f.Yanked {
			reason := f.YankedReason
			jf.YankedReason = &reason
		}
		if f.UploadTime != nil {
			jf.UploadTime = f.UploadTime.UTC().Format(time.RFC3339)
		}
		if _, ok := releases[f.Version]; !ok {
			versions = append(versions, f.Version)
		}
		releases[f.Version] = append(releases[f.Version], jf)
	}
	if len(versions) == 0 {
		h.fail(w, fmt.Errorf("%w: project %s", httpx.ErrNotFound, project))
		return
	}
	sortVersions(versions)
	if version == "" {
		version = versions[len(versions)-1]
		for i := len(versions) - 1; i >= 0; i-- {
			if !vuln.IsPrerelease("PyPI", versions[i]) {
				version = versions[i]
				break
			}
		}
	} else if _, ok := releases[version]; !ok {
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, project, version))
		return
	}
	info := map[string]any{"name": project, "version": version, "summary": "", "license": "", "requires_python": "",
		"package_url": h.svc.BaseURL(r) + "/" + Name + "/" + url.PathEscape(rp.Name) + "/simple/" + project + "/"}
	for _, f := range fs {
		if f.Version != version {
			continue
		}
		for k, v := range map[string]string{"summary": f.Summary, "license": f.License, "requires_python": f.RequiresPython} {
			if v != "" && info[k] == "" {
				info[k] = v
			}
		}
	}
	doc := map[string]any{"info": info, "urls": releases[version]}
	if asked == "" { // the project document lists every release; a version's does not
		doc["releases"] = releases
	}
	writeJSON(w, r, "application/json", doc)
}
