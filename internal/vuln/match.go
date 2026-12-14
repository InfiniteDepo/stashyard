// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"cmp"
	"slices"
	"strings"
)

// Finding is one vulnerability of a package version, merged across advisories that are aliases of each other.
type Finding struct {
	// ID is the preferred identifier: a CVE if there is one, else a GHSA, else the first advisory id.
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity"`
	// SeveritySource names who rated Severity: "osv" for an OSV advisory's rating, or the Trivy DB source of a
	// Trivy DB advisory's ("redhat", "amazon", "nvd" and so on). Empty when no advisory rates it.
	SeveritySource string  `json:"severitySource,omitempty"`
	Score          float64 `json:"score,omitempty"`
	// Fixed lists the lowest fixed version of each affected range above the version; empty if none is known.
	Fixed []string `json:"fixed,omitempty"`
	Refs  []string `json:"references,omitempty"`
	// Malicious is true for a known malicious package (an OpenSSF MAL-* report): it counts whatever the policy.
	Malicious bool `json:"malicious,omitempty"`
	// Sources name the publishers of the merged advisories, with links (docs/vulnerabilities.md).
	Sources []Attribution `json:"sources,omitempty"`
}

// HasID reports whether id names this finding or one of its aliases.
func (f *Finding) HasID(id string) bool {
	return strings.EqualFold(f.ID, id) || slices.ContainsFunc(f.Aliases, func(a string) bool { return strings.EqualFold(a, id) })
}

// match evaluates candidates for version and merges advisories that share an id or alias. Findings are sorted by
// severity, most severe first (known malicious packages before everything), then by id.
func match(cands []candidate, version string) []Finding {
	type hit struct {
		adv   Advisory
		sev   string
		fixed []string
		// sevSource names who rated sev; vendor is true when that is the distribution vendor.
		sevSource string
		vendor    bool
		source    Attribution
	}
	var hits []hit
	for _, c := range cands {
		v := version
		if c.version != "" {
			v = c.version
		}
		if len(c.aff.Arches) > 0 && c.arch != "" && !slices.Contains(c.aff.Arches, c.arch) {
			continue // an entry for other architectures
		}
		ok, fixed := c.aff.Match(v)
		if !ok {
			continue
		}
		h := hit{adv: c.adv, sev: c.adv.Severity, fixed: fixed, sevSource: SourceOSV, source: osvAttribution(c.adv.ID)}
		if c.aff.Severity != "" {
			h.sev, h.vendor = c.aff.Severity, c.aff.VendorSeverity
			if c.aff.SeveritySource != "" {
				h.sevSource = c.aff.SeveritySource
			}
		}
		if c.adv.Source != SourceTrivy && strings.Contains(c.aff.Ecosystem, ":") {
			// OSV's distribution advisories are the distributions' own (Rocky Linux's RLSA, Ubuntu's priorities).
			h.vendor = true
		}
		if c.aff.Attribution != nil {
			h.source = *c.aff.Attribution
		}
		if h.sev == Unknown {
			h.sevSource = ""
		}
		hits = append(hits, h)
	}
	if len(hits) == 0 {
		return nil
	}
	// Union-find over ids and aliases.
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			r := find(p)
			parent[x] = r
			return r
		}
		parent[x] = x
		return x
	}
	union := func(a, b string) { parent[find(a)] = find(b) }
	for _, h := range hits {
		for _, a := range h.adv.Aliases {
			union(a, h.adv.ID)
		}
		find(h.adv.ID)
	}
	groups := map[string][]hit{}
	var order []string
	for _, h := range hits {
		root := find(h.adv.ID)
		if _, seen := groups[root]; !seen {
			order = append(order, root)
		}
		groups[root] = append(groups[root], h)
	}
	vorder := comparerFor(cands[0].aff.Ecosystem)
	out := make([]Finding, 0, len(order))
	for _, root := range order {
		g := groups[root]
		ids := map[string]bool{}
		f := Finding{Severity: Unknown}
		var fixed, refs []string
		sumRank := -1
		// A distribution vendor's own rating wins over every other (NVD's, a language database's); without one, the
		// highest rating does.
		vendorRated := slices.ContainsFunc(g, func(h hit) bool { return h.vendor && h.sev != Unknown && h.sev != "" })
		for _, h := range g {
			ids[h.adv.ID] = true
			for _, a := range h.adv.Aliases {
				ids[a] = true
			}
			if (!vendorRated || h.vendor) && severityRank(h.sev) > severityRank(f.Severity) {
				f.Severity, f.SeveritySource = h.sev, h.sevSource
			}
			if !slices.Contains(f.Sources, h.source) {
				f.Sources = append(f.Sources, h.source)
			}
			f.Score = max(f.Score, h.adv.Score)
			if h.adv.Summary != "" && severityRank(h.sev) > sumRank {
				f.Summary, sumRank = h.adv.Summary, severityRank(h.sev)
			}
			fixed = append(fixed, h.fixed...)
			refs = append(refs, h.adv.Refs...)
		}
		all := make([]string, 0, len(ids))
		for id := range ids {
			all = append(all, id)
		}
		slices.Sort(all)
		f.Malicious = slices.ContainsFunc(all, isMaliciousID)
		f.ID = preferredID(all)
		f.Aliases = slices.DeleteFunc(all, func(s string) bool { return s == f.ID })
		slices.SortFunc(fixed, func(x, y string) int { c, _ := vorder(x, y); return c })
		f.Fixed = slices.Compact(fixed)
		slices.Sort(refs)
		f.Refs = slices.Compact(refs)
		slices.SortFunc(f.Sources, func(a, b Attribution) int {
			return cmp.Or(strings.Compare(a.Source, b.Source), strings.Compare(a.Name, b.Name), strings.Compare(a.URL, b.URL))
		})
		if len(f.Refs) > 10 {
			f.Refs = f.Refs[:10]
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int { // known malicious packages first
		if a.Malicious != b.Malicious {
			if a.Malicious {
				return -1
			}
			return 1
		}
		if d := severityRank(b.Severity) - severityRank(a.Severity); d != 0 {
			return d
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func preferredID(ids []string) string {
	for _, prefix := range []string{"CVE-", "GHSA-"} {
		for _, id := range ids {
			if strings.HasPrefix(id, prefix) {
				return id
			}
		}
	}
	return ids[0]
}

// maxSeverity returns the most severe level among findings, or "" if there are none.
func maxSeverity(fs []Finding) string {
	best := ""
	for _, f := range fs {
		if best == "" || severityRank(f.Severity) > severityRank(best) {
			best = f.Severity
		}
	}
	return best
}
