// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// Policy is the effective vulnerability policy of one repository: the global policy with the repository's
// overrides applied.
type Policy struct {
	Mode       string        `json:"mode"`
	Severities []string      `json:"severities"`
	FixedOnly  bool          `json:"fixedOnly"`
	Allow      []string      `json:"allowLicenses,omitempty"`
	Deny       []string      `json:"denyLicenses,omitempty"`
	MinAge     time.Duration `json:"-"`
}

// DefaultPolicy is the global policy when none is configured: block critical and high (requirements §1.4,
// secure by default).
func DefaultPolicy() repo.VulnPolicy {
	return repo.VulnPolicy{Mode: repo.VulnBlock, Severities: []string{Critical, High}}
}

// Effective resolves the policy for rp.
func Effective(global repo.VulnPolicy, rp *repo.Repository) Policy {
	p := Policy{Mode: global.Mode, Severities: global.Severities}
	if p.Mode == "" {
		p.Mode = repo.VulnBlock
	}
	if p.Severities == nil {
		p.Severities = []string{Critical, High}
	}
	fixed := global.FixedOnly
	lic := global.Licenses
	minAge := global.MinAge
	if o := rp.Vulnerabilities; o != nil {
		if o.Mode != "" {
			p.Mode = o.Mode
		}
		if o.Severities != nil {
			p.Severities = o.Severities
		}
		if o.FixedOnly != nil {
			fixed = o.FixedOnly
		}
		if o.Licenses != nil {
			lic = o.Licenses
		}
		if o.MinAge != nil {
			minAge = o.MinAge
		}
	}
	if fixed != nil {
		p.FixedOnly = *fixed
	} else {
		p.FixedOnly = rp.Kind == repo.Remote
	}
	if lic != nil {
		p.Allow, p.Deny = lic.Allow, lic.Deny
	}
	if minAge != nil {
		p.MinAge = time.Duration(*minAge)
	}
	return p
}

// Evaluated is a finding with the policy's verdict.
type Evaluated struct {
	Finding
	// Counted is true if the finding counts against the policy (severity, fix availability, no exception).
	Counted bool `json:"counted"`
	// Exception is the id of the exception that accepts it, if any.
	Exception int64 `json:"exception,omitempty"`
}

// Violation is a failed license or minimum-age rule.
type Violation struct {
	Rule      string `json:"rule"`
	Message   string `json:"message"`
	Exception int64  `json:"exception,omitempty"`
}

// Decision is the gate's verdict on one artifact.
type Decision struct {
	Repository string `json:"repository"`
	Path       string `json:"path,omitempty"`
	// Name is how the client refers to the artifact, such as an image reference, when that is not the path.
	Name       string      `json:"name,omitempty"`
	Package    *Package    `json:"package,omitempty"`
	Mode       string      `json:"mode"`
	Findings   []Evaluated `json:"findings"`
	Violations []Violation `json:"violations"`
	// Failed is true if anything counts against the policy.
	Failed bool `json:"failed"`
	// Blocked is true if the download is refused (mode block and Failed).
	Blocked bool `json:"blocked"`
}

// Subject is what the policy evaluates.
type Subject struct {
	Repository string
	Path       string
	Digest     string
	// MediaType is set for container image manifests, whose stored content scan is evaluated.
	MediaType   string
	Package     *Package
	Licenses    []string
	PublishedAt *time.Time
	// Archive is set for package archives, whose stored content scan is evaluated when archive scans are on.
	Archive bool
	// Unscanned says why a package archive could not be content-scanned; it fails RuleContentScan.
	Unscanned string
}

// evaluate applies policy p and exceptions to the findings of subject s.
func evaluate(p Policy, s Subject, findings []Finding, excs []*Exception, now time.Time) *Decision {
	d := &Decision{Repository: s.Repository, Path: s.Path, Package: s.Package, Mode: p.Mode,
		Findings: []Evaluated{}, Violations: []Violation{}}
	var applicable []*Exception
	for _, e := range excs {
		if e.matches(s.Repository, s.Package, s.Digest, now) {
			applicable = append(applicable, e)
		}
	}
	for _, f := range findings {
		// Stored findings evaluated before the flag existed, and content scans, are marked by their ids too.
		f.Malicious = f.Malicious || f.maliciousID() != ""
		ev := Evaluated{Finding: f}
		// A known malicious package counts whatever the severities and fixes the policy counts, and only an
		// exception that waives RuleMalicious accepts it.
		accepts := (*Exception).acceptsFinding
		if f.Malicious {
			ev.Counted, accepts = true, (*Exception).acceptsMalicious
		} else {
			ev.Counted = slices.Contains(p.Severities, f.Severity) && (!p.FixedOnly || len(f.Fixed) > 0)
		}
		if ev.Counted {
			for _, e := range applicable {
				if accepts(e, &f) {
					ev.Counted, ev.Exception = false, e.ID
					break
				}
			}
		}
		d.Failed = d.Failed || ev.Counted
		d.Findings = append(d.Findings, ev)
	}
	addViolation := func(rule, msg string) {
		v := Violation{Rule: rule, Message: msg}
		for _, e := range applicable {
			if e.waives(rule) {
				v.Exception = e.ID
				break
			}
		}
		d.Failed = d.Failed || v.Exception == 0
		d.Violations = append(d.Violations, v)
	}
	if len(s.Licenses) > 0 {
		if denied := intersectFold(s.Licenses, p.Deny); len(denied) > 0 {
			addViolation(RuleLicense, "license "+strings.Join(denied, ", ")+" is denied")
		} else if len(p.Allow) > 0 && len(intersectFold(s.Licenses, p.Allow)) == 0 {
			addViolation(RuleLicense, "license "+strings.Join(s.Licenses, ", ")+" is not on the allowed list")
		}
	}
	if p.MinAge > 0 && s.PublishedAt != nil {
		if age := now.Sub(*s.PublishedAt); age < p.MinAge {
			addViolation(RuleMinAge, fmt.Sprintf("published %s ago, the minimum age is %s",
				age.Truncate(time.Minute), p.MinAge))
		}
	}
	if s.Unscanned != "" {
		addViolation(RuleContentScan, s.Unscanned)
	}
	d.Blocked = d.Failed && p.Mode == repo.VulnBlock
	return d
}

// mergeFindings appends to have the findings of more whose ids it does not hold yet: an archive's content scan
// often reports the package's own advisories too. A finding it holds already gains the aliases only the scan
// knows, so a malicious-package report (MAL-*) named by the scan alone is not lost.
func mergeFindings(have, more []Finding) []Finding {
	seen := map[string]int{}
	for i, f := range have {
		seen[f.ID] = i
		for _, a := range f.Aliases {
			seen[a] = i
		}
	}
	for _, f := range more {
		i, ok := seen[f.ID]
		if !ok {
			seen[f.ID] = len(have)
			have = append(have, f)
			continue
		}
		h := &have[i]
		for _, id := range append([]string{f.ID}, f.Aliases...) {
			if !h.HasID(id) {
				h.Aliases = append(slices.Clone(h.Aliases), id)
				seen[id] = i
			}
		}
	}
	return have
}

func intersectFold(have, list []string) []string {
	var out []string
	for _, h := range have {
		if slices.ContainsFunc(list, func(l string) bool { return strings.EqualFold(l, h) }) {
			out = append(out, h)
		}
	}
	return out
}

// Message is the text a blocked client shows: what is wrong, how to fix it, and how to get an exception.
func (d *Decision) Message(detailsURL, requestURL string) string {
	var b strings.Builder
	what := d.Path
	if d.Name != "" {
		what = d.Name
	} else if d.Package != nil {
		what = d.Package.Display()
	}
	fmt.Fprintf(&b, "%s is blocked by the vulnerability policy of repository %s:", what, d.Repository)
	n := 0
	for _, f := range d.Findings {
		if !f.Counted {
			continue
		}
		if n == 5 {
			fmt.Fprintf(&b, " and %d more;", countCounted(d.Findings)-5)
			break
		}
		fix := "no fixed version yet"
		if len(f.Fixed) > 0 {
			fix = "fixed in " + f.Fixed[0]
		}
		if f.Malicious {
			fmt.Fprintf(&b, " %s (known malicious package);", strings.Join(f.maliciousIDs(), ", "))
		} else {
			fmt.Fprintf(&b, " %s (%s, %s);", f.ID, f.Severity, fix)
		}
		n++
	}
	for _, v := range d.Violations {
		if v.Exception == 0 {
			fmt.Fprintf(&b, " %s;", v.Message)
		}
	}
	s := strings.TrimSuffix(b.String(), ";") + "."
	if detailsURL != "" {
		s += " Details: " + detailsURL + "."
	}
	if d.hasMalicious() {
		s += " This version is reported as malware: remove it, and check any machine that installed it." +
			" Only an administrator can approve an exception"
		if requestURL != "" {
			s += ": " + requestURL
		}
		return s + "."
	}
	s += " Use a fixed version, or request an exception"
	if requestURL != "" {
		s += ": " + requestURL
	} else {
		s += " in the portal (Security, Exception requests)"
	}
	return s + "; someone with the scan-exception permission on " + d.Repository + " approves it."
}

// RequestQuery returns the query string that pre-fills the portal's exception request form for this decision:
// the repository, the package (or the digest) and exact version, and what failed.
func (d *Decision) RequestQuery(digest string) url.Values {
	v := url.Values{"repository": {d.Repository}}
	if d.Package != nil {
		if p, err := packageurl.FromString(d.Package.PURL); err == nil {
			p.Version = ""
			v.Set("package", p.ToString())
			v.Set("versions", d.Package.Version)
		}
	}
	if v.Get("package") == "" && digest != "" {
		v.Set("digest", digest)
	}
	var ids, rules []string
	for _, f := range d.Findings {
		if f.Counted && f.Malicious {
			ids = append(ids, f.maliciousIDs()...) // the ids an exception for it must name
		} else if f.Counted {
			ids = append(ids, f.ID)
		}
	}
	for _, x := range d.Violations {
		if x.Exception == 0 {
			rules = append(rules, x.Rule)
		}
	}
	if d.hasMalicious() {
		rules = append(rules, RuleMalicious)
	}
	if len(ids) > 0 {
		v.Set("advisories", strings.Join(ids, ", "))
	}
	if len(rules) > 0 {
		v.Set("rules", strings.Join(rules, ", "))
	}
	return v
}

func countCounted(fs []Evaluated) int {
	n := 0
	for _, f := range fs {
		if f.Counted {
			n++
		}
	}
	return n
}
