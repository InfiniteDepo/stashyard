// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestMaliciousCountsWhateverThePolicy: a known malicious package (MAL-*) fails every policy, even one that counts
// no severity, only critical, or only fixed vulnerabilities, and the message says what it is and who may accept it.
func TestMaliciousCountsWhateverThePolicy(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	pkg := &Package{Ecosystem: "npm", Name: "evil-pkg", Version: "1.0.0", PURL: "pkg:npm/evil-pkg@1.0.0"}
	s := Subject{Repository: "npm-remote", Path: "evil-pkg/-/evil-pkg-1.0.0.tgz", Package: pkg}
	mal := Finding{ID: "MAL-2026-1234", Severity: Unknown, Malicious: true}
	low := Finding{ID: "CVE-2026-0001", Severity: Low}
	for _, pol := range []Policy{
		{Mode: repo.VulnBlock, Severities: []string{}},
		{Mode: repo.VulnBlock, Severities: []string{Critical}, FixedOnly: true},
		{Mode: repo.VulnBlock, Severities: Severities, FixedOnly: true},
	} {
		d := evaluate(pol, s, []Finding{mal, low}, nil, now)
		if !d.Blocked || !d.Findings[0].Counted || !d.Findings[0].Malicious || d.Findings[1].Counted {
			t.Errorf("policy %+v: decision = %+v", pol, d)
		}
	}
	// Report-only reports it; the policy's mode is the administrator's choice.
	if d := evaluate(Policy{Mode: repo.VulnReportOnly}, s, []Finding{mal}, nil, now); !d.Failed || d.Blocked {
		t.Errorf("report-only = %+v", d)
	}
	// Findings stored before the flag existed (and content scans) are recognized by their ids, aliases too.
	for _, f := range []Finding{{ID: "MAL-2026-1234"}, {ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"mal-2026-1234"}}} {
		if d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{f}, nil, now); !d.Blocked || !d.Findings[0].Malicious {
			t.Errorf("unflagged %+v: %+v", f, d)
		}
	}

	d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{mal}, nil, now)
	msg := d.Message("https://registry.example.org/x", "https://registry.example.org/ui/security/requests?r")
	for _, want := range []string{"evil-pkg@1.0.0 is blocked", "MAL-2026-1234 (known malicious package)", "malware",
		"Only an administrator can approve an exception: https://registry.example.org/ui/security/requests?r"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "scan-exception") || strings.Contains(msg, "Use a fixed version") {
		t.Errorf("message offers the ordinary exception path: %q", msg)
	}
	if q := d.RequestQuery("").Encode(); q != "advisories=MAL-2026-1234&package=pkg%3Anpm%2Fevil-pkg&repository=npm-remote&rules=malicious&versions=1.0.0" {
		t.Errorf("request query = %s", q)
	}
}

// TestMaliciousExceptions: only an exception that waives the malicious rule and names the MAL id accepts a known
// malicious package; an ordinary exception, even for every advisory, does not.
func TestMaliciousExceptions(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	pkg := &Package{Ecosystem: "npm", Name: "evil-pkg", Version: "1.0.0", PURL: "pkg:npm/evil-pkg@1.0.0"}
	s := Subject{Repository: "npm-remote", Package: pkg}
	mal := Finding{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"MAL-2026-1234"}, Severity: Critical, Malicious: true}
	exc := func(advisories, rules []string) *Exception {
		return &Exception{ID: 9, Repository: "npm-remote", Ecosystem: "npm", Name: "evil-pkg", Advisories: advisories,
			Rules: rules, ExpiresAt: now.Add(time.Hour)}
	}
	for name, e := range map[string]*Exception{
		"every advisory":               exc([]string{"*"}, nil),
		"the MAL id without the rule":  exc([]string{"MAL-2026-1234"}, nil),
		"the rule with *":              exc([]string{"*"}, []string{RuleMalicious}),
		"the rule with another id":     exc([]string{"GHSA-aaaa-bbbb-cccc"}, []string{RuleMalicious}),
		"the rule with another report": exc([]string{"MAL-2026-9999"}, []string{RuleMalicious}),
		"every other rule":             exc([]string{"*"}, []string{RuleLicense, RuleMinAge, RuleContentScan}),
	} {
		if d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{mal}, []*Exception{e}, now); !d.Blocked {
			t.Errorf("%s accepted a malicious package: %+v", name, d)
		}
	}
	ok := exc([]string{"mal-2026-1234"}, []string{RuleMalicious})
	d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{mal}, []*Exception{ok}, now)
	if d.Failed || d.Findings[0].Exception != 9 || statusOf(d) != StatusExcepted {
		t.Errorf("admin exception = %+v", d)
	}
	// The malicious rule does not change how the exception treats ordinary findings.
	cve := Finding{ID: "CVE-2026-0001", Severity: High, Fixed: []string{"1.0.1"}}
	if d := evaluate(Policy{Mode: repo.VulnBlock, Severities: []string{High}}, s, []Finding{mal, cve}, []*Exception{ok}, now); !d.Blocked ||
		d.Findings[0].Counted || !d.Findings[1].Counted {
		t.Errorf("ordinary finding with a malicious exception = %+v", d)
	}

	// Validation: the rule needs the MAL id it accepts.
	good := Exception{Repository: "npm-remote", Package: "pkg:npm/evil-pkg", Advisories: []string{"MAL-2026-1234"},
		Rules: []string{RuleMalicious}, Reason: "security team analysis", ExpiresAt: now.Add(time.Hour)}
	if err := good.validate(now, 24*time.Hour); err != nil {
		t.Errorf("valid malicious exception: %v", err)
	}
	for _, adv := range [][]string{{"*"}, {"GHSA-aaaa-bbbb-cccc"}, {}} {
		e := good
		e.Advisories = adv
		if err := e.validate(now, 24*time.Hour); !errors.Is(err, ErrInvalid) {
			t.Errorf("advisories %v accepted: %v", adv, err)
		}
	}
	if !WaivesMalicious(good.Rules) || WaivesMalicious([]string{RuleLicense}) {
		t.Error("WaivesMalicious")
	}

	// A finding carrying two reports is accepted only when both are named.
	two := Finding{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"MAL-2026-1234", "MAL-2026-5678"}, Malicious: true}
	if d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{two}, []*Exception{ok}, now); !d.Blocked {
		t.Errorf("one of two reports accepted the finding: %+v", d)
	}
	both := exc([]string{"MAL-2026-1234", "MAL-2026-5678"}, []string{RuleMalicious})
	if d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{two}, []*Exception{both}, now); d.Failed {
		t.Errorf("both reports named: %+v", d)
	}
}

// TestMaliciousAliasRequest: a report merged under a GHSA (a GitHub malware advisory) is named by the GHSA, but the
// message and the pre-filled request name the MAL id, so the request it leads to validates and its exception
// accepts the finding.
func TestMaliciousAliasRequest(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	pkg := &Package{Ecosystem: "npm", Name: "evil-pkg", Version: "1.0.0", PURL: "pkg:npm/evil-pkg@1.0.0"}
	s := Subject{Repository: "npm-remote", Package: pkg}
	f := Finding{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"MAL-2026-1234"}, Severity: Critical}
	d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{f}, nil, now)
	if msg := d.Message("", ""); !strings.Contains(msg, "MAL-2026-1234 (known malicious package)") {
		t.Errorf("message = %q", msg)
	}
	q := d.RequestQuery("")
	if q.Get("advisories") != "MAL-2026-1234" || q.Get("rules") != RuleMalicious {
		t.Fatalf("request query = %s", q.Encode())
	}
	e := Exception{Repository: q.Get("repository"), Package: q.Get("package"), Versions: q.Get("versions"),
		Advisories: strings.Split(q.Get("advisories"), ", "), Rules: []string{q.Get("rules")}, Reason: "checked",
		ExpiresAt: now.Add(time.Hour)}
	if err := e.validate(now, 24*time.Hour); err != nil {
		t.Fatalf("pre-filled request does not validate: %v", err)
	}
	e.ID = 3
	if d := evaluate(Policy{Mode: repo.VulnBlock}, s, []Finding{f}, []*Exception{&e}, now); d.Failed {
		t.Errorf("pre-filled exception does not accept the finding: %+v", d)
	}
}

// TestMergeFindingsKeepsScanAliases: a content scan's finding for an advisory already held adds the aliases only
// the scan knows, so a MAL report it names marks the finding malicious.
func TestMergeFindingsKeepsScanAliases(t *testing.T) {
	held := []Finding{{ID: "CVE-2026-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Severity: Low}}
	orig := held[0].Aliases
	scan := []Finding{{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"MAL-2026-1234", "CVE-2026-0001"}},
		{ID: "MAL-2026-1234"}, {ID: "CVE-2026-0002"}}
	out := mergeFindings(held, scan)
	if len(out) != 2 || !slices.Equal(out[0].Aliases, []string{"GHSA-aaaa-bbbb-cccc", "MAL-2026-1234"}) ||
		out[1].ID != "CVE-2026-0002" || len(orig) != 1 {
		t.Fatalf("merged = %+v (original aliases %v)", out, orig)
	}
	d := evaluate(Policy{Mode: repo.VulnBlock, Severities: []string{}}, Subject{Repository: "r"}, out, nil, time.Now())
	if !d.Blocked || !d.Findings[0].Malicious {
		t.Errorf("decision = %+v", d)
	}
}

// TestMatchMarksMalicious: an advisory merged with a MAL report is a malicious finding, listed first.
func TestMatchMarksMalicious(t *testing.T) {
	aff := Affected{Ecosystem: "npm", Versions: []string{"1.0.0"}}
	fs := match([]candidate{
		cand("GHSA-crit", []string{"CVE-2026-0001"}, Critical, 9.8, aff),
		cand("MAL-2026-1234", []string{"GHSA-mmmm"}, Unknown, 0, aff),
		cand("GHSA-mmmm", nil, Critical, 0, aff),
	}, "1.0.0")
	if len(fs) != 2 || fs[0].ID != "GHSA-mmmm" || !fs[0].Malicious || fs[0].maliciousID() != "MAL-2026-1234" ||
		fs[1].Malicious || fs[1].maliciousID() != "" {
		t.Errorf("findings = %+v", fs)
	}
	if isMaliciousID("MAL-") || isMaliciousID("MALWARE-1") || !isMaliciousID("MAL-2022-1") {
		t.Error("isMaliciousID")
	}
}

// TestMaliciousInReports: the CSV report has a malicious column, the CycloneDX SBOM marks the vulnerability with
// CWE-506 and a stashyard:malicious property, and the SPDX SBOM annotates the package and links the report.
func TestMaliciousInReports(t *testing.T) {
	rows := []ReportRow{
		{Path: "evil-pkg/-/evil-pkg-1.0.0.tgz", PURL: "pkg:npm/evil-pkg@1.0.0", Digest: "sha256:aa", Status: StatusFailed,
			Findings: []Evaluated{{Finding: Finding{ID: "MAL-2026-1234", Severity: Unknown, Malicious: true}, Counted: true}}},
		{Path: "lodash/-/lodash-4.17.20.tgz", PURL: "pkg:npm/lodash@4.17.20", Digest: "sha256:bb", Status: StatusFailed,
			Findings: []Evaluated{{Finding: Finding{ID: "CVE-2021-23337", Severity: High}, Counted: true}}},
		{Path: "clean/-/clean-1.0.0.tgz", PURL: "pkg:npm/clean@1.0.0", Digest: "sha256:cc", Status: StatusClean},
	}
	var buf bytes.Buffer
	if err := writeReportCSV(&buf, rowsOf(rows)); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(records) != 4 {
		t.Fatalf("csv = %q, %v", records, err)
	}
	for i, want := range []string{"malicious", "true", "false", ""} {
		if r := records[i]; len(r) != 11 || r[10] != want {
			t.Errorf("csv line %d = %q, want 11 cells ending in %q", i, r, want)
		}
	}

	rp := &repo.Repository{Name: "npm-remote"}
	var cdx struct {
		Vulnerabilities []struct {
			ID         string
			CWEs       []int `json:"cwes"`
			Properties []struct{ Name, Value string }
		}
	}
	decodeWritten(t, func(j *jsonWriter) error { return writeCycloneDX(j, rp, rowsOf(rows), "", "2026-12-01T00:00:00Z") }, &cdx)
	if len(cdx.Vulnerabilities) != 2 {
		t.Fatalf("cyclonedx = %+v", cdx)
	}
	if v := cdx.Vulnerabilities[0]; v.ID != "MAL-2026-1234" || !slices.Equal(v.CWEs, []int{506}) || len(v.Properties) != 1 ||
		v.Properties[0].Name != "stashyard:malicious" || v.Properties[0].Value != "true" {
		t.Errorf("malicious vulnerability = %+v", v)
	}
	if v := cdx.Vulnerabilities[1]; v.CWEs != nil || v.Properties != nil {
		t.Errorf("ordinary vulnerability = %+v", v)
	}

	var spdx struct {
		Packages []struct {
			ExternalRefs []struct{ ReferenceCategory, ReferenceType, ReferenceLocator string }
			Annotations  []struct{ AnnotationType, Annotator, AnnotationDate, Comment string }
		}
	}
	decodeWritten(t, func(j *jsonWriter) error { return writeSPDX(j, rp, rowsOf(rows), "", "2026-12-01T00:00:00Z") }, &spdx)
	p := spdx.Packages[0]
	if len(p.ExternalRefs) != 2 || p.ExternalRefs[1].ReferenceCategory != "SECURITY" || p.ExternalRefs[1].ReferenceType != "advisory" ||
		p.ExternalRefs[1].ReferenceLocator != "https://osv.dev/vulnerability/MAL-2026-1234" || len(p.Annotations) != 1 ||
		p.Annotations[0].AnnotationType != "OTHER" || p.Annotations[0].AnnotationDate != "2026-12-01T00:00:00Z" ||
		!strings.HasPrefix(p.Annotations[0].Annotator, "Tool: stashyard-") ||
		!strings.Contains(p.Annotations[0].Comment, "stashyard:malicious") || !strings.Contains(p.Annotations[0].Comment, "MAL-2026-1234") {
		t.Errorf("malicious spdx package = %+v", p)
	}
	for _, p := range spdx.Packages[1:] {
		if len(p.ExternalRefs) != 1 || p.Annotations != nil {
			t.Errorf("ordinary spdx package = %+v", p)
		}
	}
}

// rowsOf yields rows, as a report reads them from the database.
func rowsOf(rows []ReportRow) rowSource {
	return func(fn func(*ReportRow) error) error {
		for i := range rows {
			if err := fn(&rows[i]); err != nil {
				return err
			}
		}
		return nil
	}
}

// decodeWritten decodes the JSON document write streams.
func decodeWritten(t *testing.T, write func(*jsonWriter) error, out any) {
	t.Helper()
	var buf bytes.Buffer
	if err := write(&jsonWriter{w: &buf}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(buf.Bytes(), out); err != nil {
		t.Fatalf("%v:\n%s", err, buf.Bytes())
	}
}
