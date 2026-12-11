// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Audit limits: a lockfile of a large monorepo lists a few thousand packages.
const (
	maxAuditBody     = 32 << 20
	maxAuditPackages = 20000
)

// bulkAdvisory is one advisory in npm's bulk audit response.
type bulkAdvisory struct {
	ID                 uint32   `json:"id"`
	URL                string   `json:"url"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	VulnerableVersions string   `json:"vulnerable_versions"`
	CWE                []string `json:"cwe"`
	CVSS               struct {
		Score        float64 `json:"score"`
		VectorString *string `json:"vectorString"`
	} `json:"cvss"`
}

// auditBulk answers npm audit (POST /-/npm/v1/security/advisories/bulk) from the advisories the vulnerability gate
// holds. The request maps package names to the versions installed; the response lists, per package, the advisories
// affecting any of them, with vulnerable_versions naming exactly the affected installed versions.
func (h *handler) auditBulk(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate == nil {
		httpx.JSON(w, http.StatusOK, map[string]any{})
		return
	}
	var body io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			h.fail(w, fmt.Errorf("%w: invalid gzip body", httpx.ErrBadRequest))
			return
		}
		defer func() { _ = gz.Close() }()
		body = gz
	}
	var req map[string][]string
	if err := json.NewDecoder(io.LimitReader(body, maxAuditBody)).Decode(&req); err != nil {
		h.fail(w, fmt.Errorf("%w: expected {\"package\": [\"version\", ...]}", httpx.ErrBadRequest))
		return
	}
	if len(req) > maxAuditPackages {
		h.fail(w, fmt.Errorf("%w: at most %d packages per audit", httpx.ErrBadRequest, maxAuditPackages))
		return
	}
	out := map[string][]bulkAdvisory{}
	for name, versions := range req {
		if !validName(name) {
			continue
		}
		byID := map[string]*bulkAdvisory{}
		affected := map[string][]string{}
		var order []string
		for _, v := range versions {
			pkg, err := vuln.ParsePURL(purlOf(name, v))
			if err != nil {
				continue
			}
			findings, err := h.svc.Gate.Findings(r.Context(), pkg)
			if err != nil {
				h.fail(w, err)
				return
			}
			for _, f := range findings {
				a := byID[f.ID]
				if a == nil {
					a = &bulkAdvisory{ID: advisoryNumber(f.ID), URL: advisoryURL(f), Title: f.Summary,
						Severity: npmSeverity(f.Severity), CWE: []string{}}
					a.CVSS.Score = f.Score
					if a.Title == "" {
						a.Title = f.ID
					}
					byID[f.ID] = a
					order = append(order, f.ID)
				}
				if !slices.Contains(affected[f.ID], v) {
					affected[f.ID] = append(affected[f.ID], v)
				}
			}
		}
		for _, id := range order {
			a := byID[id]
			a.VulnerableVersions = strings.Join(affected[id], " || ")
			out[name] = append(out[name], *a)
		}
	}
	httpx.JSON(w, http.StatusOK, out)
}

// npmSeverity maps a gate severity to npm's names.
func npmSeverity(s string) string {
	switch s {
	case vuln.Critical, vuln.High, vuln.Low:
		return s
	case vuln.Medium:
		return "moderate"
	}
	return "info"
}

// advisoryNumber gives an advisory id the numeric id npm expects, stable across requests.
func advisoryNumber(id string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return h.Sum32()
}

// advisoryURL links an advisory: its GHSA page when it has one, else OSV.
func advisoryURL(f vuln.Finding) string {
	for _, id := range append([]string{f.ID}, f.Aliases...) {
		if strings.HasPrefix(id, "GHSA-") {
			return "https://github.com/advisories/" + id
		}
	}
	return "https://osv.dev/vulnerability/" + f.ID
}
