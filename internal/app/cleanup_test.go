// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// TestCleanup covers cleanup through the API across two nodes: policy validation, the dry-run preview, a manual
// run on the job queue, the trash and restore, legal holds, and the manage permission.
func TestCleanup(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	ctx := context.Background()

	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"libs","format":"generic","kind":"local",
		"cleanup":{"rules":[{"paths":["x/**"],"action":"cleanup"}]}}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"v","format":"generic","kind":"virtual",
		"virtual":{"members":[]},"cleanup":{"default":{"action":"cleanup","olderThan":"30d"}}}`, admin)
	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local","cleanup":{
		"rules":[{"name":"releases","paths":["releases/**"],"action":"keep"},
		         {"name":"snapshots","paths":["snapshots/**"],"action":"cleanup","olderThan":"30d"}]}}`)
	for _, p := range []string{"snapshots/old.tgz", "snapshots/new.tgz", "snapshots/held.tgz", "releases/1.0.tgz"} {
		mustDo(t, 201, "PUT", a+"/generic/libs/"+p, "content of "+p, admin)
	}
	if _, err := nodes[0].app.Pool.Exec(ctx, `UPDATE artifacts SET updated_at = now() - interval '40 days'
		WHERE path IN ('snapshots/old.tgz', 'snapshots/held.tgz', 'releases/1.0.tgz')`); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Cleanup struct {
			Rules []struct{ OlderThan string }
		}
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs", "", admin).json(t, &got)
	if len(got.Cleanup.Rules) != 2 || got.Cleanup.Rules[1].OlderThan != "30d" {
		t.Errorf("stored policy = %+v", got)
	}

	// Legal hold, then the preview shows exactly what would go.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/libs/legal-hold?path=snapshots/held.tgz", "", admin)
	mustDo(t, 409, "DELETE", b+"/generic/libs/snapshots/held.tgz", "", admin)
	var pv struct {
		Artifacts   int
		KeptForever int
		Protected   map[string]int
		FreedBytes  int64
		Trash       bool
		Candidates  []struct{ Path, Rule, Reason string }
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/cleanup/preview", "", admin).json(t, &pv)
	if pv.Artifacts != 1 || pv.Candidates[0].Path != "snapshots/old.tgz" || pv.Candidates[0].Rule != "snapshots" ||
		pv.KeptForever != 1 || pv.Protected["legalHold"] != 1 || !pv.Trash || pv.FreedBytes == 0 {
		t.Fatalf("preview = %+v", pv)
	}
	// A draft policy is previewed without saving it.
	mustDo(t, 200, "POST", a+"/api/v1/repositories/libs/cleanup/preview",
		`{"default":{"action":"cleanup","olderThan":"1h"}}`, admin).json(t, &pv)
	if pv.Artifacts != 1 || pv.Protected["newestVersion"] != 1 { // releases/1.0.tgz is the newest of its folder
		t.Errorf("draft preview = %+v", pv)
	}
	mustDo(t, 400, "POST", a+"/api/v1/repositories/libs/cleanup/preview", `{"default":{"action":"cleanup"}}`, admin)

	// Only managers may run, preview and restore.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"dev","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"libs-dev","repositories":["libs"],
		"grants":[{"user":"dev","actions":["read","deploy","delete"]}]}`, admin)
	quickPasswords(t, nodes[0], "dev")
	dev := map[string]string{"Authorization": "Basic " + basic("dev", userPW)}
	for _, c := range [][2]string{{"GET", "/cleanup/preview"}, {"POST", "/cleanup/run"}, {"GET", "/trash"},
		{"PUT", "/legal-hold?path=snapshots/new.tgz"}} {
		mustDo(t, 403, c[0], a+"/api/v1/repositories/libs"+c[1], "", dev)
	}

	// Manage limited to some paths covers holds on those paths, but not cleanup or the trash, which span the
	// whole repository.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"lead","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"libs-snapshots","repositories":["libs"],
		"paths":["snapshots/**"],"grants":[{"user":"lead","actions":["manage"]}]}`, admin)
	quickPasswords(t, nodes[0], "lead")
	lead := map[string]string{"Authorization": "Basic " + basic("lead", userPW)}
	for _, c := range [][2]string{{"GET", "/cleanup/preview"}, {"POST", "/cleanup/run"}, {"GET", "/cleanup/runs"},
		{"GET", "/trash"}, {"DELETE", "/trash"}, {"PUT", "/legal-hold?path=releases/1.0.tgz"}} {
		mustDo(t, 403, c[0], a+"/api/v1/repositories/libs"+c[1], "", lead)
	}
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/libs/legal-hold?path=snapshots/new.tgz", "", lead)
	mustDo(t, 200, "DELETE", a+"/api/v1/repositories/libs/legal-hold?path=snapshots/new.tgz", "", lead)

	// A manual run goes through the job queue on whichever node picks it up.
	var q struct{ Queued bool }
	mustDo(t, 202, "POST", a+"/api/v1/repositories/libs/cleanup/run", "", admin).json(t, &q)
	if !q.Queued {
		t.Error("run not queued")
	}
	var runs struct {
		Runs []struct {
			State   string
			Trashed int
			Actor   string
		}
	}
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/cleanup/runs", "", admin).json(t, &runs)
		return len(runs.Runs) == 1 && runs.Runs[0].State != "running"
	})
	if runs.Runs[0].State != "succeeded" || runs.Runs[0].Trashed != 1 || runs.Runs[0].Actor != "bootstrap" {
		t.Fatalf("runs = %+v", runs)
	}
	mustDo(t, 404, "GET", b+"/generic/libs/snapshots/old.tgz", "", admin)
	var audit struct{ Entries []struct{ Target string } }
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=artifact.cleanup", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Target != "libs/snapshots/old.tgz" {
		t.Errorf("audit = %+v", audit)
	}

	// Restore from the trash on the other node.
	var trash struct{ Entries []struct{ ID int64 } }
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/trash", "", admin).json(t, &trash)
	if len(trash.Entries) != 1 {
		t.Fatalf("trash = %+v", trash)
	}
	mustDo(t, 400, "POST", b+"/api/v1/repositories/libs/trash/restore", `{}`, admin)
	var res struct{ Restored []string }
	mustDo(t, 200, "POST", b+"/api/v1/repositories/libs/trash/restore", fmt.Sprintf(`{"ids":[%d]}`, trash.Entries[0].ID), admin).json(t, &res)
	if len(res.Restored) != 1 {
		t.Errorf("restore = %+v", res)
	}
	if r := mustDo(t, 200, "GET", a+"/generic/libs/snapshots/old.tgz", "", admin); !strings.Contains(string(r.body), "old.tgz") {
		t.Errorf("restored content = %s", r.body)
	}
	mustDo(t, 404, "DELETE", a+"/api/v1/repositories/libs/trash/12345", "", admin)

	// Releasing the hold lets the repository be deleted again.
	mustDo(t, 409, "DELETE", a+"/api/v1/repositories/libs", "", admin)
	mustDo(t, 200, "DELETE", a+"/api/v1/repositories/libs/legal-hold?path=snapshots/held.tgz", "", admin)
	mustDo(t, 204, "DELETE", a+"/api/v1/repositories/libs", "", admin)
}
