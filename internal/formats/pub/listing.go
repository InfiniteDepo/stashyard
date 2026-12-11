// SPDX-License-Identifier: Apache-2.0

package pub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// ecosystem is Pub's name in OSV.
const ecosystem = "Pub"

// version is one version of a package listing.
type version struct {
	Version       string          `json:"version"`
	Retracted     bool            `json:"retracted,omitempty"`
	ArchiveURL    string          `json:"archive_url"`
	ArchiveSHA256 string          `json:"archive_sha256,omitempty"`
	Pubspec       json.RawMessage `json:"pubspec"`
	Published     string          `json:"published,omitempty"`
}

// listingDoc is a package listing.
type listingDoc struct {
	Name              string    `json:"name"`
	IsDiscontinued    bool      `json:"isDiscontinued,omitempty"`
	ReplacedBy        string    `json:"replacedBy,omitempty"`
	AdvisoriesUpdated string    `json:"advisoriesUpdated,omitempty"`
	Latest            *version  `json:"latest"`
	Versions          []version `json:"versions"`
}

// collected is what collect finds of a package in a repository.
type collected struct {
	versions     []version
	discontinued bool
	replacedBy   string
}

// listing serves a package's versions.
func (h *handler) listing(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	c, err := h.collect(r, rp, name, 0, nil, h.hostedURL(r, rp), false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(c.versions) == 0 {
		h.fail(w, fmt.Errorf("%w: package %s", artifact.ErrNotFound, name))
		return
	}
	doc := listingDoc{Name: name, IsDiscontinued: c.discontinued, ReplacedBy: c.replacedBy, Versions: c.versions,
		Latest: latest(c.versions)}
	if h.svc.Gate != nil {
		advs, err := h.svc.Gate.PackageAdvisories(r.Context(), ecosystem, name)
		if err != nil {
			h.fail(w, err)
			return
		}
		var updated time.Time
		for _, a := range advs {
			if a.Modified.After(updated) {
				updated = a.Modified
			}
		}
		if !updated.IsZero() {
			doc.AdvisoriesUpdated = updated.UTC().Format(time.RFC3339)
		}
	}
	writeJSON(w, http.StatusOK, doc)
}

// latest picks the version pub shows as current: the highest that is neither retracted nor a pre-release, else
// the highest not retracted, else the highest.
func latest(vs []version) *version {
	var best *version
	rank := func(v *version) int {
		switch {
		case v.Retracted:
			return 0
		case vuln.IsPrerelease(ecosystem, v.Version):
			return 1
		}
		return 2
	}
	for i := range vs {
		v := &vs[i]
		if best == nil || rank(v) > rank(best) {
			best = v
			continue
		}
		if rank(v) == rank(best) {
			if c, ok := vuln.CompareVersions(ecosystem, v.Version, best.Version); ok && c > 0 {
				best = v
			}
		}
	}
	return best
}

// collect gathers a package's versions in rp, archive URLs pointing under base. Through a virtual repository a
// version is listed once, local members first; remote versions of a package a local member hosts are left out,
// whatever the caller may read. Versions whose archives the caller may not read are left out.
func (h *handler) collect(r *http.Request, rp *repo.Repository, name string, depth int, chain []*repo.Repository, base string, localOnly bool) (collected, error) {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
	}
	readable := func(p string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, p, auth.Read) != nil {
				return false
			}
		}
		return true
	}
	archiveURL := func(v string) string { return base + "/packages/" + name + "/versions/" + v + ".tar.gz" }
	var out collected
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, name+"/")
		if err != nil {
			return out, err
		}
		for _, a := range page {
			v, ok := strings.CutSuffix(strings.TrimPrefix(a.Path, name+"/"), ".tar.gz")
			var m meta
			if !ok || !versionRE.MatchString(v) || json.Unmarshal(a.Metadata, &m) != nil || len(m.Pubspec) == 0 || !readable(a.Path) {
				continue
			}
			out.versions = append(out.versions, version{Version: v, ArchiveURL: archiveURL(v), ArchiveSHA256: m.SHA256,
				Pubspec: m.Pubspec, Published: a.CreatedAt.UTC().Format(time.RFC3339)})
		}
	case repo.Remote:
		if localOnly {
			return out, nil // a virtual repository above hosts the package locally
		}
		d, err := h.remoteListing(ctx, rp, name)
		if isNotFound(err) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out.discontinued, out.replacedBy = d.IsDiscontinued, d.ReplacedBy
		for _, v := range d.Versions {
			if !readable(archivePath(name, v.Version)) {
				continue
			}
			out.versions = append(out.versions, version{Version: v.Version, Retracted: v.Retracted, ArchiveURL: archiveURL(v.Version),
				ArchiveSHA256: strings.ToLower(v.ArchiveSHA256), Pubspec: v.Pubspec, Published: v.Published})
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return out, nil
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return out, err
			}
			localOnly = hosted
		}
		members := h.members(r, rp)
		seen := map[string]bool{}
		for _, local := range []bool{true, false} {
			for _, m := range members {
				if (m.Kind == repo.Remote) == local {
					continue
				}
				c, err := h.collect(r, m, name, depth+1, chain, base, localOnly)
				if err != nil {
					return out, err
				}
				if c.discontinued && !out.discontinued {
					out.discontinued, out.replacedBy = true, c.replacedBy
				}
				for _, v := range c.versions {
					if !seen[v.Version] {
						seen[v.Version] = true
						out.versions = append(out.versions, v)
					}
				}
			}
		}
	}
	return out, nil
}

// osvAdvisory is an advisory in the form dart pub reads: OSV, with the affected versions listed one by one.
type osvAdvisory struct {
	ID               string            `json:"id"`
	Aliases          []string          `json:"aliases"`
	Summary          string            `json:"summary,omitempty"`
	Modified         string            `json:"modified"`
	Published        string            `json:"published,omitempty"`
	References       []osvReference    `json:"references"`
	Affected         []osvAffected     `json:"affected"`
	DatabaseSpecific map[string]string `json:"database_specific"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvAffected struct {
	Package  osvPackage `json:"package"`
	Versions []string   `json:"versions"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// advisories serves the advisories the vulnerability gate holds for a package, each listing the package's versions
// (as this repository lists them to the caller) it affects; dart pub warns about them on pub get.
func (h *handler) advisories(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	c, err := h.collect(r, rp, name, 0, nil, h.hostedURL(r, rp), false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(c.versions) == 0 {
		h.fail(w, fmt.Errorf("%w: package %s", artifact.ErrNotFound, name))
		return
	}
	out := []osvAdvisory{}
	var updated time.Time
	if h.svc.Gate != nil {
		advs, err := h.svc.Gate.PackageAdvisories(r.Context(), ecosystem, name)
		if err != nil {
			h.fail(w, err)
			return
		}
		for _, a := range advs {
			if a.Modified.After(updated) {
				updated = a.Modified
			}
			affected := []string{}
			for _, v := range c.versions {
				for i := range a.Affected {
					if ok, _ := a.Affected[i].Match(v.Version); ok {
						affected = append(affected, v.Version)
						break
					}
				}
			}
			if len(affected) == 0 {
				continue
			}
			e := osvAdvisory{ID: a.ID, Aliases: a.Aliases, Summary: a.Summary, Modified: a.Modified.UTC().Format(time.RFC3339),
				References: []osvReference{}, Affected: []osvAffected{{Package: osvPackage{Ecosystem: ecosystem, Name: name}, Versions: affected}},
				DatabaseSpecific: map[string]string{"pub_display_url": "https://osv.dev/vulnerability/" + a.ID}}
			if e.Aliases == nil {
				e.Aliases = []string{}
			}
			if a.Published != nil {
				e.Published = a.Published.UTC().Format(time.RFC3339)
			}
			for _, ref := range a.Refs {
				e.References = append(e.References, osvReference{Type: "WEB", URL: ref})
			}
			out = append(out, e)
		}
	}
	doc := map[string]any{"advisories": out}
	if !updated.IsZero() {
		doc["advisoriesUpdated"] = updated.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, doc)
}
