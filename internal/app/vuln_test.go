// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func osvZip(t *testing.T, records ...string) []byte {
	t.Helper()
	b, err := osvZipBytes(records...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// osvZipBytes builds an OSV all.zip export of the records.
func osvZipBytes(records ...string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, r := range records {
		w, err := zw.Create(fmt.Sprintf("r%d.json", i))
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(r)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func osvRecord(id, alias, name, severity, fixed string) string {
	events := `[{"introduced":"0"}]`
	if fixed != "" {
		events = `[{"introduced":"0"},{"fixed":"` + fixed + `"}]`
	}
	return `{"id":"` + id + `","aliases":["` + alias + `"],"modified":"2026-11-01T00:00:00Z","summary":"Problem in ` + name +
		`","database_specific":{"severity":"` + severity + `"},"affected":[{"package":{"ecosystem":"npm","name":"` + name +
		`"},"ranges":[{"type":"SEMVER","events":` + events + `}]}]}`
}

func uploadPkg(t *testing.T, base, repo, path, purl string, extra map[string]string) {
	t.Helper()
	h := map[string]string{"Authorization": "Bearer " + token, "X-Stashyard-Package": purl}
	for k, v := range extra {
		h[k] = v
	}
	mustDo(t, 201, "PUT", base+"/generic/"+repo+"/"+path, "content of "+purl, h)
}

// TestVulnerabilityGate covers advisories import, blocking across nodes, exceptions with their permission, report-only
// mode, rules, events, reports, SBOMs and blocking of newly vulnerable versions.
func TestVulnerabilityGate(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	feed := osvZip(t, osvRecord("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "lodash", "HIGH", "4.17.21"),
		osvRecord("GHSA-low0-0000-0000", "CVE-2020-0001", "lodash", "LOW", "4.17.19"))
	var imp struct{ Advisories int }
	r := do(t, "POST", a+"/api/v1/vulnerabilities/import?feed=npm", bytes.NewReader(feed), admin)
	if r.code != 200 {
		t.Fatalf("import: %d %s", r.code, r.body)
	}
	r.json(t, &imp)
	if imp.Advisories != 2 {
		t.Fatalf("imported %d", imp.Advisories)
	}
	createRepo(t, a, `{"name":"js","format":"generic","kind":"local","anonymousRead":true}`)
	uploadPkg(t, a, "js", "lodash/4.17.20/lodash.tgz", "pkg:npm/lodash@4.17.20", nil)
	uploadPkg(t, a, "js", "lodash/4.17.21/lodash.tgz", "pkg:npm/lodash@4.17.21", nil)
	mustDo(t, 201, "PUT", a+"/generic/js/readme.txt", "no package", admin)
	mustDo(t, 400, "PUT", a+"/generic/js/bad.tgz", "x", map[string]string{"Authorization": "Bearer " + token,
		"X-Stashyard-Package": "lodash 1.0"})
	// Coordinates the gate cannot check are refused rather than stored and served unchecked.
	if r := mustDo(t, 400, "PUT", a+"/generic/js/thing.bin", "x", map[string]string{"Authorization": "Bearer " + token,
		"X-Stashyard-Package": "pkg:generic/thing@1.0"}); !strings.Contains(string(r.body), "unsupported package type") {
		t.Errorf("unsupported purl = %s", r.body)
	}

	// Blocked on both nodes, with a message clients can show; HEAD too.
	for _, base := range []string{a, b} {
		r := mustDo(t, 403, "GET", base+"/generic/js/lodash/4.17.20/lodash.tgz", "", nil)
		var body struct {
			Error           string
			Vulnerabilities struct {
				Blocked  bool
				Findings []struct {
					ID      string
					Counted bool
				}
			}
		}
		r.json(t, &body)
		if !strings.Contains(body.Error, "CVE-2021-23337 (high, fixed in 4.17.21)") || !body.Vulnerabilities.Blocked ||
			r.hdr.Get("X-Stashyard-Blocked") != "vulnerability-policy" || len(body.Vulnerabilities.Findings) != 1 {
			t.Fatalf("blocked body = %s", r.body)
		}
	}
	mustDo(t, 403, "HEAD", a+"/generic/js/lodash/4.17.20/lodash.tgz", "", nil)
	mustDo(t, 200, "GET", a+"/generic/js/lodash/4.17.21/lodash.tgz", "", nil)
	mustDo(t, 200, "GET", a+"/generic/js/readme.txt", "", nil)

	// Package lookups and the check endpoint.
	var pf struct{ Findings []struct{ ID string } }
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/packages?purl=pkg:npm/lodash@4.17.18", "", admin).json(t, &pf)
	if len(pf.Findings) != 2 || pf.Findings[0].ID != "CVE-2021-23337" {
		t.Errorf("package findings = %+v", pf)
	}
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/advisories/CVE-2021-23337", "", admin)
	mustDo(t, 401, "GET", a+"/api/v1/vulnerabilities/advisories/CVE-2021-23337", "", nil)
	var dec struct{ Blocked bool }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/js/vulnerabilities/check?path=lodash/4.17.20/lodash.tgz", "", nil).json(t, &dec)
	if !dec.Blocked {
		t.Error("check endpoint does not report the block")
	}

	// Exceptions need the scan-exception permission on the repository.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"dev","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"sec","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"js-sec","repositories":["js"],
		"grants":[{"user":"sec","actions":["scan-exception"]},{"user":"dev","actions":["read"]}]}`, admin)
	exp := time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	excBody := `{"repository":"js","package":"pkg:npm/lodash","versions":"<4.17.21","advisories":["GHSA-35jh-r3h4-6jhm"],
		"reason":"only used in tests","expiresAt":"` + exp + `"}`
	quickPasswords(t, nodes[0], "dev", "sec")
	devAuth := map[string]string{"Authorization": "Basic " + basic("dev", userPW)}
	secAuth := map[string]string{"Authorization": "Basic " + basic("sec", userPW)}
	mustDo(t, 403, "POST", a+"/api/v1/vulnerabilities/exceptions", excBody, devAuth)
	mustDo(t, 403, "POST", a+"/api/v1/vulnerabilities/exceptions", strings.Replace(excBody, `"js"`, `"*"`, 1), secAuth)
	var exc struct {
		ID       int64
		Approver string
	}
	mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exceptions", excBody, secAuth).json(t, &exc)
	if exc.Approver != "sec" {
		t.Errorf("approver = %q", exc.Approver)
	}
	eventually(t, 200, "GET", b+"/generic/js/lodash/4.17.20/lodash.tgz") // the other node sees it after NOTIFY
	var el struct{ Exceptions []struct{ ID int64 } }
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/exceptions", "", devAuth).json(t, &el)
	if len(el.Exceptions) != 1 {
		t.Errorf("dev sees %+v", el)
	}
	mustDo(t, 200, "GET", fmt.Sprintf("%s/api/v1/vulnerabilities/exceptions/%d", a, exc.ID), "", devAuth)
	mustDo(t, 403, "DELETE", fmt.Sprintf("%s/api/v1/vulnerabilities/exceptions/%d", a, exc.ID), "", devAuth)
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/api/v1/vulnerabilities/exceptions/%d", a, exc.ID), "", secAuth)
	eventually(t, 403, "GET", b+"/generic/js/lodash/4.17.20/lodash.tgz")

	// Exception requests: readers submit, scan-exception holders approve or reject, never their own.
	reqs := a + "/api/v1/vulnerabilities/exception-requests"
	mustDo(t, 401, "POST", reqs, excBody, nil)
	mustDo(t, 400, "POST", reqs, strings.Replace(excBody, `"js"`, `"*"`, 1), devAuth)
	mustDo(t, 400, "POST", reqs, strings.Replace(excBody, `"reason":"only used in tests"`, `"reason":" "`, 1), devAuth)
	type request struct {
		ID          int64
		Status      string
		RequestedBy string
		DecidedBy   string
		ExceptionID *int64
		CanDecide   bool
	}
	var rq1, rq2 request
	mustDo(t, 201, "POST", reqs, excBody, devAuth).json(t, &rq1)
	if rq1.Status != "pending" || rq1.RequestedBy != "dev" || rq1.CanDecide {
		t.Errorf("request = %+v", rq1)
	}
	mustDo(t, 201, "POST", reqs, excBody, devAuth).json(t, &rq2)
	mustDo(t, 403, "POST", fmt.Sprintf("%s/%d/approve", reqs, rq1.ID), "", devAuth)
	var pending struct{ Requests []request }
	mustDo(t, 200, "GET", reqs+"?status=pending", "", secAuth).json(t, &pending)
	if len(pending.Requests) != 2 || !pending.Requests[0].CanDecide {
		t.Errorf("pending for sec = %+v", pending)
	}
	mustDo(t, 400, "GET", reqs+"?status=maybe", "", secAuth)
	mustDo(t, 404, "GET", reqs+"/999999", "", secAuth)
	var rejected request
	mustDo(t, 200, "POST", fmt.Sprintf("%s/%d/reject", reqs, rq2.ID), `{"note":"duplicate"}`, secAuth).json(t, &rejected)
	if rejected.Status != "rejected" || rejected.DecidedBy != "sec" {
		t.Errorf("rejected = %+v", rejected)
	}
	tooLate := time.Now().Add(400 * 24 * time.Hour).UTC().Format(time.RFC3339)
	mustDo(t, 400, "POST", fmt.Sprintf("%s/%d/approve", reqs, rq1.ID), `{"expiresAt":"`+tooLate+`"}`, secAuth)
	shorter := time.Now().Add(2 * 24 * time.Hour).UTC().Format(time.RFC3339)
	var approved request
	mustDo(t, 200, "POST", fmt.Sprintf("%s/%d/approve", reqs, rq1.ID), `{"expiresAt":"`+shorter+`","note":"ok"}`, secAuth).
		json(t, &approved)
	if approved.Status != "approved" || approved.ExceptionID == nil {
		t.Fatalf("approved = %+v", approved)
	}
	mustDo(t, 409, "POST", fmt.Sprintf("%s/%d/approve", reqs, rq1.ID), "", secAuth)
	mustDo(t, 409, "POST", fmt.Sprintf("%s/%d/reject", reqs, rq2.ID), "", secAuth)
	eventually(t, 200, "GET", b+"/generic/js/lodash/4.17.20/lodash.tgz")
	var granted struct{ Approver, Reason string }
	mustDo(t, 200, "GET", fmt.Sprintf("%s/api/v1/vulnerabilities/exceptions/%d", a, *approved.ExceptionID), "", devAuth).
		json(t, &granted)
	if granted.Approver != "sec" || granted.Reason != "only used in tests" {
		t.Errorf("granted = %+v", granted)
	}
	var mine struct{ Requests []request }
	mustDo(t, 200, "GET", reqs, "", devAuth).json(t, &mine)
	if len(mine.Requests) != 2 || mine.Requests[0].CanDecide {
		t.Errorf("dev's requests = %+v", mine)
	}
	var audited struct{ Entries []struct{ Actor string } }
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=vulnerabilities.exception-request.approve", "", admin).json(t, &audited)
	if len(audited.Entries) != 1 || audited.Entries[0].Actor != "sec" {
		t.Errorf("audit = %+v", audited)
	}
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/api/v1/vulnerabilities/exceptions/%d", a, *approved.ExceptionID), "", secAuth)
	var afterRevoke request
	mustDo(t, 200, "GET", fmt.Sprintf("%s/%d", reqs, rq1.ID), "", devAuth).json(t, &afterRevoke)
	if afterRevoke.ExceptionID != nil {
		t.Errorf("revoked exception still linked: %+v", afterRevoke)
	}
	eventually(t, 403, "GET", b+"/generic/js/lodash/4.17.20/lodash.tgz")

	// Report-only serves the download and records it.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/js", `{"name":"js","format":"generic","kind":"local","anonymousRead":true,
		"vulnerabilities":{"mode":"report-only"}}`, admin)
	eventually(t, 200, "GET", b+"/generic/js/lodash/4.17.20/lodash.tgz") // config reaches b through NOTIFY
	mustDo(t, 400, "PUT", a+"/api/v1/repositories/js", `{"name":"js","format":"generic","kind":"local",
		"vulnerabilities":{"mode":"sometimes"}}`, admin)

	// License and minimum-age rules.
	createRepo(t, a, `{"name":"strict","format":"generic","kind":"local","anonymousRead":true,
		"vulnerabilities":{"licenses":{"deny":["AGPL-3.0-only"]},"minAge":"48h"}}`)
	uploadPkg(t, a, "strict", "a.tgz", "pkg:npm/left-pad@1.3.0", map[string]string{"X-Stashyard-Package-Licenses": "AGPL-3.0-only"})
	uploadPkg(t, a, "strict", "b.tgz", "pkg:npm/left-pad@1.3.1", map[string]string{
		"X-Stashyard-Package-Published": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)})
	uploadPkg(t, a, "strict", "c.tgz", "pkg:npm/left-pad@1.3.2", map[string]string{"X-Stashyard-Package-Licenses": "MIT",
		"X-Stashyard-Package-Published": time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)})
	if r := mustDo(t, 403, "GET", a+"/generic/strict/a.tgz", "", nil); !strings.Contains(string(r.body), "AGPL-3.0-only is denied") {
		t.Errorf("license block = %s", r.body)
	}
	if r := mustDo(t, 403, "GET", a+"/generic/strict/b.tgz", "", nil); !strings.Contains(string(r.body), "minimum age") {
		t.Errorf("min-age block = %s", r.body)
	}
	mustDo(t, 200, "GET", a+"/generic/strict/c.tgz", "", nil)
	mustDo(t, 400, "PUT", a+"/generic/strict/d.tgz", "x", map[string]string{"Authorization": "Bearer " + token,
		"X-Stashyard-Package-Published": "yesterday"})

	// Events: admins see all, readers see their repository's.
	var evs struct {
		Events []struct{ Outcome, Repository, Actor, IP string }
	}
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/events", "", admin).json(t, &evs)
		return len(evs.Events) >= 6
	})
	outcomes := map[string]int{}
	for _, e := range evs.Events {
		outcomes[e.Outcome]++
	}
	if outcomes["reported"] != 1 || outcomes["blocked"] < 5 || evs.Events[0].IP == "" {
		t.Errorf("events = %+v", evs.Events)
	}
	mustDo(t, 403, "GET", a+"/api/v1/vulnerabilities/events", "", devAuth)
	// Readers see their repository's events, but not who downloaded or from where.
	evs.Events = nil
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/events?repository=js", "", devAuth).json(t, &evs)
	if len(evs.Events) == 0 || evs.Events[0].IP != "" || evs.Events[0].Actor != "" {
		t.Errorf("reader events = %+v", evs.Events)
	}
	var sum struct {
		Buckets []struct{ Blocked, Reported int }
	}
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/events/summary?interval=hour", "", admin).json(t, &sum)
	if len(sum.Buckets) == 0 || sum.Buckets[len(sum.Buckets)-1].Reported != 1 {
		t.Errorf("summary = %+v", sum)
	}
	mustDo(t, 400, "GET", a+"/api/v1/vulnerabilities/events/summary?interval=week", "", admin)

	// Reports, once uploads have been evaluated in the background.
	type row struct {
		Path, Status, MaxSeverity string
	}
	var rep struct{ Artifacts []row }
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", a+"/api/v1/repositories/js/vulnerabilities", "", devAuth).json(t, &rep)
		return len(rep.Artifacts) == 2 && rep.Artifacts[0].Status != "pending" && rep.Artifacts[1].Status != "pending"
	})
	if rep.Artifacts[0].Status != "failed" || rep.Artifacts[0].MaxSeverity != "high" || rep.Artifacts[1].Status != "clean" {
		t.Errorf("report = %+v", rep.Artifacts)
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/js/vulnerabilities?status=failed", "", devAuth).json(t, &rep)
	if len(rep.Artifacts) != 1 {
		t.Errorf("failed only = %+v", rep.Artifacts)
	}
	csvBody := mustDo(t, 200, "GET", a+"/api/v1/repositories/js/vulnerabilities?format=csv", "", devAuth).body
	if !bytes.Contains(csvBody, []byte("CVE-2021-23337")) || !bytes.HasPrefix(csvBody, []byte("path,purl,status")) {
		t.Errorf("csv = %s", csvBody)
	}
	var bom struct {
		BOMFormat       string `json:"bomFormat"`
		Components      []struct{ PURL string }
		Vulnerabilities []struct {
			ID      string
			Affects []struct{ Ref string }
		}
	}
	r = mustDo(t, 200, "GET", a+"/api/v1/repositories/js/sbom", "", devAuth)
	if err := json.Unmarshal(r.body, &bom); err != nil || bom.BOMFormat != "CycloneDX" || len(bom.Components) != 2 ||
		len(bom.Vulnerabilities) != 1 || bom.Vulnerabilities[0].Affects[0].Ref != "pkg:npm/lodash@4.17.20" {
		t.Errorf("cyclonedx = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", a+"/api/v1/repositories/js/sbom?format=spdx", "", devAuth); !bytes.Contains(r.body, []byte(`"SPDX-2.3"`)) ||
		!bytes.Contains(r.body, []byte("pkg:npm/lodash@4.17.21")) || r.hdr.Get("Content-Type") != "application/spdx+json" {
		t.Errorf("spdx = %s", r.body)
	}
	mustDo(t, 400, "GET", a+"/api/v1/repositories/js/sbom?format=xml", "", devAuth)

	// One package, one version of it, or one artifact.
	type filtered struct {
		Metadata struct {
			Component struct{ Name, Version, PURL string }
		}
		Components      []struct{ PURL string }
		Vulnerabilities []struct{ ID string }
	}
	sbomOf := func(query string) filtered {
		t.Helper()
		var f filtered
		mustDo(t, 200, "GET", a+"/api/v1/repositories/js/sbom?"+query, "", devAuth).json(t, &f)
		return f
	}
	if f := sbomOf("package=pkg:npm/lodash"); len(f.Components) != 2 || f.Metadata.Component.Name != "lodash" ||
		f.Metadata.Component.Version != "" || len(f.Vulnerabilities) != 1 {
		t.Errorf("package SBOM = %+v", f)
	}
	if f := sbomOf("package=" + url.QueryEscape("pkg:npm/lodash@4.17.20")); len(f.Components) != 1 ||
		f.Components[0].PURL != "pkg:npm/lodash@4.17.20" || f.Metadata.Component.Version != "4.17.20" || len(f.Vulnerabilities) != 1 {
		t.Errorf("version SBOM = %+v", f)
	}
	if f := sbomOf("package=" + url.QueryEscape("pkg:npm/lodash@4.17.21")); len(f.Components) != 1 || len(f.Vulnerabilities) != 0 {
		t.Errorf("clean version SBOM = %+v", f)
	}
	if f := sbomOf("path=" + url.QueryEscape(rep.Artifacts[0].Path)); len(f.Components) != 1 {
		t.Errorf("artifact SBOM = %+v", f)
	}
	r = mustDo(t, 200, "GET", a+"/api/v1/repositories/js/sbom?format=spdx&package="+url.QueryEscape("pkg:npm/lodash@4.17.20"), "", devAuth)
	if !bytes.Contains(r.body, []byte("pkg:npm/lodash@4.17.20")) || bytes.Contains(r.body, []byte("pkg:npm/lodash@4.17.21")) ||
		!strings.Contains(r.hdr.Get("Content-Disposition"), `js-pkg_npm_lodash_4.17.20-sbom-spdx.json`) {
		t.Errorf("version SPDX = %s %v", r.body, r.hdr)
	}
	// A name is matched whole (no prefixes, and _ and % are not wildcards); nothing matching is a 404.
	for _, q := range []string{"pkg:npm/lo", "pkg:npm/lodas_", "pkg:npm/%25", "pkg:npm/lodash@9.9.9", "pkg:pypi/lodash"} {
		mustDo(t, 404, "GET", a+"/api/v1/repositories/js/sbom?package="+url.QueryEscape(q), "", devAuth)
	}
	mustDo(t, 404, "GET", a+"/api/v1/repositories/js/sbom?path=nothing-here.tgz", "", devAuth)
	var onlyLodash struct{ Artifacts []row }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/js/vulnerabilities?package=pkg:npm/lodash", "", devAuth).json(t, &onlyLodash)
	if len(onlyLodash.Artifacts) != 2 {
		t.Errorf("report for one package = %+v", onlyLodash.Artifacts)
	}

	// A new advisory blocks an already stored version at once, and re-evaluation updates the report.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/js", `{"name":"js","format":"generic","kind":"local","anonymousRead":true}`, admin)
	next := osvZip(t, osvRecord("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "lodash", "HIGH", "4.17.21"),
		osvRecord("GHSA-newe-r000-0000", "CVE-2026-0002", "lodash", "CRITICAL", ""))
	mustDo(t, 200, "POST", b+"/api/v1/vulnerabilities/import?feed=npm", string(next), admin)
	eventuallyBlocked(t, a+"/generic/js/lodash/4.17.21/lodash.tgz", "CVE-2026-0002")
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", a+"/api/v1/repositories/js/vulnerabilities?status=failed", "", devAuth).json(t, &rep)
		return len(rep.Artifacts) == 2
	})
	var st struct {
		Generation int64
		Feeds      []struct {
			Name       string
			Advisories int
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/status", "", devAuth).json(t, &st)
	if st.Generation < 2 || len(st.Feeds) != 1 || st.Feeds[0].Advisories != 2 {
		t.Errorf("status = %+v", st)
	}
	// An empty severities list counts none, rather than inheriting the default.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/js", `{"name":"js","format":"generic","kind":"local","anonymousRead":true,
		"vulnerabilities":{"severities":[]}}`, admin)
	eventually(t, 200, "GET", a+"/generic/js/lodash/4.17.21/lodash.tgz")

	// Deleting a repository deletes its exceptions, so they never apply to a new repository of the same name.
	mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exceptions", strings.Replace(excBody, `"js"`, `"strict"`, 1), admin)
	mustDo(t, 204, "DELETE", a+"/api/v1/repositories/strict", "", admin)
	var left struct{ Exceptions []struct{ Repository string } }
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/exceptions", "", admin).json(t, &left)
	for _, e := range left.Exceptions {
		if e.Repository == "strict" {
			t.Errorf("exception survived its repository: %+v", left)
		}
	}

	mustDo(t, 403, "POST", a+"/api/v1/vulnerabilities/import?feed=npm", string(next), devAuth)
	mustDo(t, 400, "POST", a+"/api/v1/vulnerabilities/import?feed=npm", "not a zip", admin)
	mustDo(t, 202, "POST", a+"/api/v1/vulnerabilities/refresh", "", admin)
}

// eventually retries an anonymous request for up to 5 seconds until it returns code, for changes that reach other
// nodes asynchronously through LISTEN/NOTIFY.
func eventually(t *testing.T, code int, method, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := do(t, method, url, nil, nil)
		if r.code == code {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s %s = %d %s, want %d", method, url, r.code, r.body, code)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	waitWithin(t, 15*time.Second, cond)
}

// waitWithin polls cond until it holds, failing the test after d.
func waitWithin(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// eventuallyBlocked retries an anonymous download for up to 5 seconds until the vulnerability gate refuses it
// naming cve. An advisory imported through one node reaches the gate's cache on the others asynchronously, through
// LISTEN/NOTIFY.
func eventuallyBlocked(t *testing.T, url, cve string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := do(t, "GET", url, nil, nil)
		if r.code == 403 && strings.Contains(string(r.body), cve) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s = %d %s, want 403 naming %s", url, r.code, r.body, cve)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestReportsRespectPathPermissions checks that a user who may read only some paths of a repository gets reports
// and SBOMs of those paths only, whatever filter they ask for.
func TestReportsRespectPathPermissions(t *testing.T) {
	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"split","format":"generic","kind":"local"}`)
	uploadPkg(t, a, "split", "team-a/a-pkg-1.0.0.tgz", "pkg:npm/a-pkg@1.0.0", nil)
	uploadPkg(t, a, "split", "team-b/b-pkg-1.0.0.tgz", "pkg:npm/b-pkg@1.0.0", nil)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"teama","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"split-a","repositories":["split"],"paths":["team-a/**"],
		"grants":[{"user":"teama","actions":["read"]}]}`, admin)
	teamA := map[string]string{"Authorization": "Basic " + basic("teama", userPW)}
	base := a + "/api/v1/repositories/split/"

	var bom struct{ Components []struct{ PURL string } }
	mustDo(t, 200, "GET", base+"sbom", "", teamA).json(t, &bom)
	if len(bom.Components) != 1 || bom.Components[0].PURL != "pkg:npm/a-pkg@1.0.0" {
		t.Errorf("SBOM for team a = %+v", bom)
	}
	if b := mustDo(t, 200, "GET", base+"sbom?format=spdx", "", teamA).body; bytes.Contains(b, []byte("b-pkg")) {
		t.Errorf("SPDX for team a shows team b's package: %s", b)
	}
	mustDo(t, 403, "GET", base+"sbom?path=team-b/b-pkg-1.0.0.tgz", "", teamA)
	mustDo(t, 404, "GET", base+"sbom?package=pkg:npm/b-pkg", "", teamA) // as if it were not there
	mustDo(t, 200, "GET", base+"sbom?path=team-a/a-pkg-1.0.0.tgz", "", teamA)

	var rep struct{ Artifacts []struct{ Path string } }
	mustDo(t, 200, "GET", base+"vulnerabilities", "", teamA).json(t, &rep)
	if len(rep.Artifacts) != 1 || rep.Artifacts[0].Path != "team-a/a-pkg-1.0.0.tgz" {
		t.Errorf("report for team a = %+v", rep)
	}
	if b := mustDo(t, 200, "GET", base+"vulnerabilities?format=csv", "", teamA).body; bytes.Contains(b, []byte("b-pkg")) {
		t.Errorf("CSV for team a shows team b's package: %s", b)
	}
	// An administrator still sees both.
	mustDo(t, 200, "GET", base+"sbom", "", admin).json(t, &bom)
	if len(bom.Components) != 2 {
		t.Errorf("SBOM for admin = %+v", bom)
	}
}
