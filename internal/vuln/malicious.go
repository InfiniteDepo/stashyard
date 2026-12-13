// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"slices"
	"strings"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
)

// Known malicious packages (issue #50): OSV publishes the OpenSSF malicious-packages reports as MAL-* records in
// each ecosystem's export, so the regular feeds import them. A finding with a MAL id counts against every policy,
// whatever its severity or fix, and only an exception that waives RuleMalicious, which only an administrator may
// create or approve, accepts it.

// RuleMalicious is the rule an exception must waive, besides naming the advisory, to accept a known malicious
// package. Only administrators create or approve such exceptions.
const RuleMalicious = "malicious"

// isMaliciousID reports whether id names an OpenSSF malicious-package report.
func isMaliciousID(id string) bool {
	return len(id) > 4 && strings.EqualFold(id[:4], "MAL-")
}

// maliciousID returns the finding's first MAL id, or "" if it has none.
func (f *Finding) maliciousID() string {
	if ids := f.maliciousIDs(); len(ids) > 0 {
		return ids[0]
	}
	return ""
}

// maliciousIDs returns every MAL id of the finding (its id and aliases), which an exception must name to accept it.
// The finding is often named by a GHSA or CVE it was merged with, so its MAL ids may be aliases only.
func (f *Finding) maliciousIDs() []string {
	var ids []string
	for _, id := range append([]string{f.ID}, f.Aliases...) {
		if isMaliciousID(id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// WaivesMalicious reports whether the exception (or request) is one only an administrator may grant.
func WaivesMalicious(rules []string) bool { return slices.Contains(rules, RuleMalicious) }

// acceptsMalicious reports whether the exception accepts a known malicious package: it must waive RuleMalicious
// and name every MAL id of the finding itself ("*", or another id of the finding, never accepts one), as accepting
// one report must not accept another merged with it.
func (e *Exception) acceptsMalicious(f *Finding) bool {
	ids := f.maliciousIDs()
	if !e.waives(RuleMalicious) || len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if !slices.ContainsFunc(e.Advisories, func(a string) bool { return strings.EqualFold(a, id) }) {
			return false
		}
	}
	return true
}

// hasMalicious reports whether a counted finding of the decision is a known malicious package.
func (d *Decision) hasMalicious() bool {
	return slices.ContainsFunc(d.Findings, func(f Evaluated) bool { return f.Counted && f.Malicious })
}

// maliciousCell is the report's malicious column for a finding.
func maliciousCell(f *Evaluated) string {
	if f.Malicious {
		return "true"
	}
	return "false"
}

// markCycloneDX marks a CycloneDX vulnerability as a malicious package: CWE-506 (Embedded Malicious Code), the
// standard field for the weakness, and the stashyard:malicious property, which tools can filter on.
func markCycloneDX(v map[string]any, f *Evaluated) {
	if !f.Malicious {
		return
	}
	v["cwes"] = []int{506}
	v["properties"] = []map[string]string{{"name": "stashyard:malicious", "value": "true"}}
}

// markSPDX marks an SPDX package that is a known malicious package, since SPDX 2.3 has no vulnerability section:
// a SECURITY advisory reference to each MAL report, and an annotation saying so.
func markSPDX(p map[string]any, r *ReportRow, now string) {
	var ids []string
	for i := range r.Findings {
		if id := r.Findings[i].maliciousID(); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	refs, _ := p["externalRefs"].([]map[string]string)
	for _, id := range ids {
		refs = append(refs, map[string]string{"referenceCategory": "SECURITY", "referenceType": "advisory",
			"referenceLocator": "https://osv.dev/vulnerability/" + id})
	}
	p["externalRefs"] = refs
	p["annotations"] = []map[string]string{{"annotationType": "OTHER", "annotator": "Tool: stashyard-" + buildinfo.Version,
		"annotationDate": now, "comment": "stashyard:malicious: known malicious package (" + strings.Join(ids, ", ") + ")"}}
}
