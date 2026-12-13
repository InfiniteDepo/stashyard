// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// malRecordJSON is an OpenSSF malicious-package report (MAL-*) as OSV's ecosystem exports carry it: no severity,
// every version affected, no fix.
func malRecordJSON(id, name string) string {
	return `{"id":"` + id + `","modified":"2026-11-01T00:00:00Z","summary":"Malicious code in ` + name + ` (npm)",
		"affected":[{"package":{"ecosystem":"npm","name":"` + name + `"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}],
		"database_specific":{"malicious-packages-origins":[{"source":"example-scanner"}]}}`
}

// TestMaliciousPackages covers issue #50: a known malicious package is blocked whatever the severity policy, on
// every node; only an exception waiving the malicious rule, which only an administrator may create or approve,
// lets it through, and that is audited; reports, SBOMs, events and the API mark it.
func TestMaliciousPackages(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	const mal = "MAL-2026-1234"
	feed := osvZip(t, malRecordJSON(mal, "evil-pkg"), osvRecord("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "lodash", "HIGH", "4.17.21"))
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=npm", string(feed), admin)

	// A policy that counts no severity at all: ordinary advisories pass, the malicious package does not.
	createRepo(t, a, `{"name":"permissive","format":"generic","kind":"local","anonymousRead":true,
		"vulnerabilities":{"severities":[]}}`)
	uploadPkg(t, a, "permissive", "evil-pkg/1.0.0/evil-pkg.tgz", "pkg:npm/evil-pkg@1.0.0", nil)
	uploadPkg(t, a, "permissive", "lodash/4.17.20/lodash.tgz", "pkg:npm/lodash@4.17.20", nil)
	evil := "/generic/permissive/evil-pkg/1.0.0/evil-pkg.tgz"
	for _, base := range []string{a, b} {
		r := mustDo(t, 403, "GET", base+evil, "", nil)
		var body struct {
			Error           string
			Vulnerabilities struct {
				Findings []struct {
					ID        string
					Malicious bool
					Counted   bool
				}
			}
		}
		r.json(t, &body)
		if !strings.Contains(body.Error, mal+" (known malicious package)") || !strings.Contains(body.Error, "Only an administrator") ||
			len(body.Vulnerabilities.Findings) != 1 || !body.Vulnerabilities.Findings[0].Malicious ||
			!body.Vulnerabilities.Findings[0].Counted || !strings.Contains(r.hdr.Get("X-Stashyard-Blocked-Reason"), mal) {
			t.Fatalf("blocked body = %s", r.body)
		}
	}
	mustDo(t, 200, "GET", a+"/generic/permissive/lodash/4.17.20/lodash.tgz", "", nil)
	// Only critical counted: still blocked.
	createRepo(t, a, `{"name":"critical-only","format":"generic","kind":"local","anonymousRead":true,
		"vulnerabilities":{"severities":["critical"],"fixedOnly":true}}`)
	uploadPkg(t, a, "critical-only", "evil.tgz", "pkg:npm/evil-pkg@2.0.0", nil)
	mustDo(t, 403, "GET", a+"/generic/critical-only/evil.tgz", "", nil)

	// The API marks it.
	var adv struct {
		ID        string
		Malicious bool
	}
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/advisories/"+mal, "", admin).json(t, &adv)
	if adv.ID != mal || !adv.Malicious {
		t.Errorf("advisory = %+v", adv)
	}
	var pf struct{ Findings []struct{ Malicious bool } }
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/packages?purl="+url.QueryEscape("pkg:npm/evil-pkg@1.0.0"), "", admin).json(t, &pf)
	if len(pf.Findings) != 1 || !pf.Findings[0].Malicious {
		t.Errorf("package findings = %+v", pf)
	}

	// A user with the scan-exception permission cannot accept it: neither the ordinary path (which is stored but
	// never covers it) nor the malicious rule.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"mdev","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"msec","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"permissive-sec","repositories":["permissive"],
		"grants":[{"user":"msec","actions":["scan-exception"]},{"user":"mdev","actions":["read"]}]}`, admin)
	devAuth := map[string]string{"Authorization": "Basic " + basic("mdev", userPW)}
	secAuth := map[string]string{"Authorization": "Basic " + basic("msec", userPW)}
	exp := time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	ordinary := `{"repository":"permissive","package":"pkg:npm/evil-pkg","advisories":["*"],
		"reason":"we trust it","expiresAt":"` + exp + `"}`
	mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exceptions", ordinary, secAuth)
	malBody := `{"repository":"permissive","package":"pkg:npm/evil-pkg","versions":"1.0.0","advisories":["` + mal + `"],
		"rules":["malicious"],"reason":"a sandboxed malware analysis","expiresAt":"` + exp + `"}`
	if r := mustDo(t, 403, "POST", a+"/api/v1/vulnerabilities/exceptions", malBody, secAuth); !strings.Contains(string(r.body), "administrator") {
		t.Errorf("non-admin malicious exception = %s", r.body)
	}
	mustDo(t, 401, "POST", a+"/api/v1/vulnerabilities/exceptions", malBody, nil)
	mustDo(t, 400, "POST", a+"/api/v1/vulnerabilities/exceptions", strings.Replace(malBody, `["`+mal+`"]`, `["*"]`, 1), admin)
	time.Sleep(time.Second) // let the exception change reach both nodes before checking it changed nothing
	for _, base := range []string{a, b} {
		mustDo(t, 403, "GET", base+evil, "", nil)
	}

	// A request for it: the scan-exception holder may not decide it; an administrator may.
	reqs := a + "/api/v1/vulnerabilities/exception-requests"
	var rq struct {
		ID          int64
		CanDecide   bool
		ExceptionID *int64
	}
	mustDo(t, 201, "POST", reqs, malBody, devAuth).json(t, &rq)
	var seen struct{ CanDecide bool }
	mustDo(t, 200, "GET", fmt.Sprintf("%s/%d", reqs, rq.ID), "", secAuth).json(t, &seen)
	if seen.CanDecide {
		t.Error("a scan-exception holder may decide a malicious request")
	}
	mustDo(t, 403, "POST", fmt.Sprintf("%s/%d/approve", reqs, rq.ID), "", secAuth)
	mustDo(t, 403, "POST", fmt.Sprintf("%s/%d/reject", reqs, rq.ID), "", secAuth)
	mustDo(t, 200, "GET", fmt.Sprintf("%s/%d", reqs, rq.ID), "", admin).json(t, &seen)
	if !seen.CanDecide {
		t.Error("an administrator may not decide a malicious request")
	}
	mustDo(t, 200, "POST", fmt.Sprintf("%s/%d/approve", reqs, rq.ID), `{"note":"analysed in a sandbox"}`, admin).json(t, &rq)
	if rq.ExceptionID == nil {
		t.Fatalf("approved = %+v", rq)
	}
	eventually(t, 200, "GET", b+evil)
	mustDo(t, 403, "GET", a+"/generic/critical-only/evil.tgz", "", nil) // another repository and version
	var audited struct {
		Entries []struct {
			Actor   string
			Details map[string]any
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=vulnerabilities.exception-request.approve", "", admin).json(t, &audited)
	if len(audited.Entries) != 1 || audited.Entries[0].Actor != "bootstrap" || audited.Entries[0].Details["malicious"] != true ||
		audited.Entries[0].Details["reason"] != "a sandboxed malware analysis" || audited.Entries[0].Details["expiresAt"] == nil ||
		audited.Entries[0].Details["requestedBy"] != "mdev" {
		t.Errorf("approval audit = %+v", audited)
	}
	// The scan-exception holder may still revoke it: that only blocks more.
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/api/v1/vulnerabilities/exceptions/%d", a, *rq.ExceptionID), "", secAuth)
	eventually(t, 403, "GET", b+evil)

	// An administrator creates one directly; that is audited too.
	var exc struct{ ID int64 }
	mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exceptions", malBody, admin).json(t, &exc)
	eventually(t, 200, "GET", b+evil)
	audited.Entries = nil
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=vulnerabilities.exception.create", "", admin).json(t, &audited)
	found := false
	for _, e := range audited.Entries {
		if e.Details["exception"] == float64(exc.ID) {
			found = e.Actor == "bootstrap" && e.Details["malicious"] == true && e.Details["reason"] == "a sandboxed malware analysis" &&
				e.Details["expiresAt"] != nil
		}
	}
	if !found {
		t.Errorf("creation audit = %+v", audited)
	}

	// Events name the rule; reports and SBOMs mark the package.
	var evs struct {
		Events []struct {
			Path  string
			Rules []string
		}
	}
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/events?repository=critical-only", "", admin).json(t, &evs)
		return len(evs.Events) > 0
	})
	if len(evs.Events[0].Rules) != 1 || evs.Events[0].Rules[0] != "malicious" {
		t.Errorf("events = %+v", evs)
	}
	var rep struct {
		Artifacts []struct {
			Status   string
			Findings []struct{ Malicious bool }
		}
	}
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", a+"/api/v1/repositories/critical-only/vulnerabilities", "", admin).json(t, &rep)
		return len(rep.Artifacts) == 1 && rep.Artifacts[0].Status != "pending"
	})
	if rep.Artifacts[0].Status != "failed" || len(rep.Artifacts[0].Findings) != 1 || !rep.Artifacts[0].Findings[0].Malicious {
		t.Errorf("report = %+v", rep)
	}
	csvBody := mustDo(t, 200, "GET", a+"/api/v1/repositories/critical-only/vulnerabilities?format=csv", "", admin).body
	if lines := strings.Split(strings.TrimSpace(string(csvBody)), "\n"); len(lines) != 2 ||
		!strings.HasSuffix(lines[0], ",malicious") || !strings.Contains(lines[1], mal) || !strings.HasSuffix(lines[1], ",true") {
		t.Errorf("csv = %s", csvBody)
	}
	if r := mustDo(t, 200, "GET", a+"/api/v1/repositories/critical-only/sbom", "", admin); !bytes.Contains(r.body, []byte(`"cwes"`)) ||
		!bytes.Contains(r.body, []byte(`"stashyard:malicious"`)) {
		t.Errorf("cyclonedx = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", a+"/api/v1/repositories/critical-only/sbom?format=spdx", "", admin); !bytes.Contains(r.body, []byte("https://osv.dev/vulnerability/"+mal)) ||
		!bytes.Contains(r.body, []byte("stashyard:malicious")) {
		t.Errorf("spdx = %s", r.body)
	}
}
