// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

const (
	maxAuditBody     = 1 << 20
	maxAuditPackages = 5000
)

// advisory is one entry of Composer's security advisories API.
type advisory struct {
	AdvisoryID       string   `json:"advisoryId"`
	PackageName      string   `json:"packageName"`
	RemoteID         string   `json:"remoteId"`
	Title            string   `json:"title"`
	Link             string   `json:"link"`
	CVE              *string  `json:"cve"`
	AffectedVersions string   `json:"affectedVersions"`
	Source           string   `json:"source"`
	ReportedAt       string   `json:"reportedAt"`
	ComposerRepo     string   `json:"composerRepository"`
	Severity         *string  `json:"severity"`
	Sources          []source `json:"sources"`
}

type source struct {
	Name     string `json:"name"`
	RemoteID string `json:"remoteId"`
}

// advisories answers composer audit (the security-advisories api-url packages.json names): packages[i] list
// package names, and the response lists, per package, every advisory the vulnerability gate holds for it, with
// the affected versions as a Composer constraint (Composer matches the installed versions itself). Packages whose
// archives the caller may not read are left out.
func (h *handler) advisories(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuditBody)
	if err := r.ParseForm(); err != nil {
		h.fail(w, fmt.Errorf("%w: expected packages[]=<vendor>/<name>", httpx.ErrBadRequest))
		return
	}
	// Composer sends packages[0]=..&packages[1]=.. (PHP's http_build_query); packages[]=.. works too.
	var names []string
	for k, vs := range r.Form {
		if k == "packages" || (strings.HasPrefix(k, "packages[") && strings.HasSuffix(k, "]")) {
			names = append(names, vs...)
		}
	}
	slices.Sort(names)
	if len(names) > maxAuditPackages {
		h.fail(w, fmt.Errorf("%w: at most %d packages per request", httpx.ErrBadRequest, maxAuditPackages))
		return
	}
	out := map[string][]advisory{}
	everything := h.readsEverything(r, rp)
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if !nameRE.MatchString(name) || out[name] != nil {
			continue
		}
		if !everything && h.svc.Auth.Authorize(r, rp, name+"/", auth.Read) != nil {
			continue
		}
		if h.svc.Gate == nil {
			continue
		}
		advs, err := h.svc.Gate.PackageAdvisories(r.Context(), "Packagist", name)
		if err != nil {
			h.fail(w, err)
			return
		}
		list := []advisory{}
		for _, a := range advs {
			var parts []string
			for _, aff := range a.Affected {
				if c := constraint(aff); c != "" {
					parts = append(parts, c)
				}
			}
			if len(parts) == 0 {
				continue
			}
			c := strings.Join(parts, "|")
			e := advisory{AdvisoryID: a.ID, PackageName: name, RemoteID: a.ID, Title: a.Summary, Link: link(a),
				AffectedVersions: c, Source: "OSV", ReportedAt: a.Modified.UTC().Format("2006-01-02 15:04:05"),
				ComposerRepo: h.repoURL(r, rp), Sources: []source{{Name: "OSV", RemoteID: a.ID}}}
			if a.Published != nil {
				e.ReportedAt = a.Published.UTC().Format("2006-01-02 15:04:05")
			}
			if e.Title == "" {
				e.Title = a.ID
			}
			for _, id := range append([]string{a.ID}, a.Aliases...) {
				if strings.HasPrefix(id, "CVE-") {
					e.CVE = &id
					break
				}
			}
			if s := severity(a.Severity); s != "" {
				e.Severity = &s
			}
			list = append(list, e)
		}
		if len(list) > 0 {
			out[name] = list
		}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"advisories": out})
}

// constraint turns an affected entry's ranges and versions into a Composer constraint:
// ">=1.0,<1.2.3|>=2.0,<2.0.1|3.0.0".
func constraint(a vuln.Affected) string {
	var parts []string
	for _, rg := range a.Ranges {
		if rg.Type != "ECOSYSTEM" && rg.Type != "SEMVER" {
			continue
		}
		lower := ""
		open := false
		for _, e := range rg.Events {
			switch {
			case e.Introduced != "":
				lower, open = e.Introduced, true
			case e.Fixed != "" && open:
				parts = append(parts, bound(lower, "<"+e.Fixed))
				open = false
			case e.LastAffected != "" && open:
				parts = append(parts, bound(lower, "<="+e.LastAffected))
				open = false
			}
		}
		if open {
			if lower == "0" {
				parts = append(parts, "*")
			} else {
				parts = append(parts, ">="+lower)
			}
		}
	}
	for _, v := range a.Versions {
		if !slices.Contains(parts, v) && versionRE.MatchString(v) {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "|")
}

func bound(lower, upper string) string {
	if lower == "0" || lower == "" {
		return upper
	}
	return ">=" + lower + "," + upper
}

func severity(s string) string {
	switch s {
	case vuln.Critical, vuln.High, vuln.Medium, vuln.Low:
		return s
	}
	return ""
}

func link(a vuln.Advisory) string {
	for _, id := range append([]string{a.ID}, a.Aliases...) {
		if strings.HasPrefix(id, "GHSA-") {
			return "https://github.com/advisories/" + id
		}
	}
	return "https://osv.dev/vulnerability/" + a.ID
}
