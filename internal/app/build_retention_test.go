// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/cleanup"
)

// TestBuildRetention covers build retention (ADR 0022) end to end: the admin-only setting and preview, a run that
// deletes old builds as the system, keeps a released one, moves the artifacts only builds kept into the trash
// (restorable) and leaves the others to each repository's cleanup policy, which then deletes them.
func TestBuildRetention(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	ctx := context.Background()

	// keep/** is kept forever by the repository's policy; everything else older than 30 days is cleaned up.
	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local","cleanup":{
		"rules":[{"paths":["keep/**"],"action":"keep"}],
		"default":{"action":"cleanup","olderThan":"30d","allowDeleteLatest":true}}}`)
	createRepo(t, a, `{"name":"prod","format":"generic","kind":"local"}`)
	for _, p := range []string{"nightly/1.bin", "keep/k.bin", "held.bin", "shared.bin", "nightly/2.bin", "rel.bin",
		"ci.bin", "other.bin", "old.bin"} {
		mustDo(t, 201, "PUT", a+"/generic/libs/"+p, "content of "+p, admin)
	}
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/libs/legal-hold?path=held.bin", "", admin)
	record := func(name, number, paths string) {
		t.Helper()
		var arts []string
		for _, p := range strings.Fields(paths) {
			arts = append(arts, fmt.Sprintf(`{"repository":"libs","path":%q}`, p))
		}
		mustDo(t, 201, "POST", a+"/api/v1/builds", fmt.Sprintf(`{"name":%q,"number":%q,"close":true,"artifacts":[%s]}`,
			name, number, strings.Join(arts, ",")), admin)
	}
	// other.bin is someone else's upload and old.bin long predates the build: the build lists them but did not
	// produce them, so retention never deletes them.
	record("nightly-app", "1", "nightly/1.bin keep/k.bin held.bin shared.bin other.bin old.bin")
	record("nightly-app", "2", "nightly/2.bin shared.bin")
	record("release-app", "1", "rel.bin")
	record("ci-app", "1", "ci.bin")
	mustDo(t, 201, "POST", a+"/api/v1/builds/release-app/1/promote", `{"target":"prod","status":"released"}`, admin)
	// Ages are counted from the server's close time: a client's finishedAt is not trusted.
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"ci-app","number":"2","close":true,
		"finishedAt":"2020-01-01T00:00:00Z","artifacts":[{"repository":"libs","path":"rel.bin"}]}`, admin)
	if _, err := nodes[0].app.Pool.Exec(ctx, `UPDATE builds SET created_at = now() - interval '60 days',
		closed_at = now() - interval '60 days' WHERE number = '1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := nodes[0].app.Pool.Exec(ctx, `UPDATE artifacts SET updated_at = now() - interval '60 days';
		UPDATE artifacts SET uploaded_by = 'someone-else' WHERE path = 'other.bin';
		UPDATE artifacts SET created_at = now() - interval '90 days' WHERE path = 'old.bin'`); err != nil {
		t.Fatal(err)
	}

	// Only admins see or change the setting, preview and runs; a delete rule needs a criterion.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"dev","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"builds-all","builds":["**"],"repositories":["libs"],
		"grants":[{"user":"dev","actions":["manage"]}]}`, admin)
	quickPasswords(t, nodes[0], "dev")
	dev := map[string]string{"Authorization": "Basic " + basic("dev", userPW)}
	const setting = `{"schedule":{"every":"24h","at":"03:00"},"rules":[
		{"name":"nightly","builds":["nightly-*"],"keepLatest":1,"deleteArtifacts":true},
		{"name":"rest","builds":["**"],"olderThan":"30d","exclude":{"promotionStatus":["released"]}}]}`
	mustDo(t, 403, "PUT", a+"/api/v1/system/settings/buildRetention", setting, dev)
	mustDo(t, 403, "GET", a+"/api/v1/build-retention/preview", "", dev)
	mustDo(t, 403, "POST", a+"/api/v1/build-retention/preview", setting, dev)
	mustDo(t, 403, "GET", a+"/api/v1/build-retention/runs", "", dev)
	mustDo(t, 400, "PUT", a+"/api/v1/system/settings/buildRetention", `{"rules":[{"builds":["**"]}]}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/build-retention/preview", `{"rules":[{"builds":["**"]}]}`, admin)

	type preview struct {
		Builds, Artifacts  int
		Excluded           map[string]int
		Protected          map[string]int
		Candidates         []struct{ Name, Number, Rule string }
		ArtifactCandidates []struct{ Repository, Path, Rule string }
	}
	var pv preview
	mustDo(t, 200, "GET", a+"/api/v1/build-retention/preview", "", admin).json(t, &pv)
	if pv.Builds != 0 {
		t.Fatalf("preview without a setting = %+v", pv)
	}
	mustDo(t, 200, "PUT", a+"/api/v1/system/settings/buildRetention", setting, admin)
	// Each node sees the saved setting; the preview shows the plan the run carries out.
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", b+"/api/v1/build-retention/preview", "", admin).json(t, &pv)
		return pv.Builds > 0
	})
	if pv.Builds != 2 || pv.Candidates[0].Name != "ci-app" || pv.Candidates[1].Name != "nightly-app" ||
		pv.Candidates[1].Number != "1" || pv.Candidates[1].Rule != "nightly" || pv.Excluded["promotionStatus"] != 1 ||
		pv.Artifacts != 1 || pv.ArtifactCandidates[0].Path != "nightly/1.bin" ||
		pv.ArtifactCandidates[0].Rule != "buildRetention: nightly" || pv.Protected["keepRule"] != 1 ||
		pv.Protected["legalHold"] != 1 || pv.Protected["pinned"] != 1 || pv.Protected["notProduced"] != 2 {
		t.Fatalf("preview = %+v", pv)
	}
	// A draft is previewed without saving it.
	mustDo(t, 200, "POST", a+"/api/v1/build-retention/preview", `{"rules":[{"builds":["**"],"olderThan":"30d"}]}`,
		admin).json(t, &pv)
	if pv.Builds != 3 || pv.Artifacts != 0 {
		t.Errorf("draft preview = %+v", pv)
	}

	// Until its build is deleted, ci.bin is protected from the repository's cleanup.
	var cpv struct {
		Protected  map[string]int
		Candidates []struct{ Path string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/libs/cleanup/preview", "", admin).json(t, &cpv)
	if slices.ContainsFunc(cpv.Candidates, func(c struct{ Path string }) bool { return c.Path == "ci.bin" }) {
		t.Fatalf("cleanup preview before retention = %+v", cpv)
	}

	rec, err := nodes[1].app.Cleanup.RunBuilds(ctx, cleanup.TriggerSchedule, cleanup.BuildSystemActor)
	if err != nil || rec == nil || rec.State != "succeeded" || rec.Builds != 2 || rec.Trashed != 1 || rec.Skipped != 0 {
		t.Fatalf("run = %+v, %v", rec, err)
	}
	var runs struct {
		Runs []struct {
			Trigger, Actor, State string
			Builds, Trashed       int
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/build-retention/runs", "", admin).json(t, &runs)
	if len(runs.Runs) != 1 || runs.Runs[0].Actor != cleanup.BuildSystemActor || runs.Runs[0].Builds != 2 ||
		runs.Runs[0].Trashed != 1 || runs.Runs[0].Trigger != "schedule" {
		t.Errorf("runs = %+v", runs)
	}
	mustDo(t, 404, "GET", a+"/api/v1/builds/nightly-app/1", "", admin)
	mustDo(t, 404, "GET", a+"/api/v1/builds/ci-app/1", "", admin)
	mustDo(t, 200, "GET", a+"/api/v1/builds/nightly-app/2", "", admin) // the newest nightly
	mustDo(t, 200, "GET", a+"/api/v1/builds/release-app/1", "", admin) // released
	var audit struct {
		Entries []struct{ Actor, Target string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=build.delete", "", admin).json(t, &audit)
	if len(audit.Entries) != 2 || audit.Entries[0].Actor != cleanup.BuildSystemActor {
		t.Errorf("build.delete audit = %+v", audit)
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=artifact.cleanup", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Target != "libs/nightly/1.bin" {
		t.Errorf("artifact.cleanup audit = %+v", audit)
	}

	// The deleted build's artifact is in the trash and can be restored; protected ones stayed.
	mustDo(t, 404, "GET", a+"/generic/libs/nightly/1.bin", "", admin)
	mustDo(t, 200, "GET", a+"/api/v1/builds/ci-app/2", "", admin) // closed just now, whatever its finishedAt
	for _, p := range []string{"keep/k.bin", "held.bin", "shared.bin", "other.bin", "old.bin"} {
		mustDo(t, 200, "GET", a+"/generic/libs/"+p, "", admin)
	}
	var trash struct {
		Entries []struct {
			ID         int64
			Path, Rule string
		}
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/trash", "", admin).json(t, &trash)
	if len(trash.Entries) != 1 || trash.Entries[0].Path != "nightly/1.bin" || trash.Entries[0].Rule != "buildRetention: nightly" {
		t.Fatalf("trash = %+v", trash)
	}
	mustDo(t, 200, "POST", b+"/api/v1/repositories/libs/trash/restore", fmt.Sprintf(`{"ids":[%d]}`, trash.Entries[0].ID), admin)
	mustDo(t, 200, "GET", a+"/generic/libs/nightly/1.bin", "", admin)

	// ci-app's rule left its artifact to the repository's cleanup policy, which now deletes it.
	mustDo(t, 200, "GET", a+"/api/v1/repositories/libs/cleanup/preview", "", admin).json(t, &cpv)
	if !slices.ContainsFunc(cpv.Candidates, func(c struct{ Path string }) bool { return c.Path == "ci.bin" }) {
		t.Fatalf("cleanup preview after retention = %+v", cpv)
	}
	libs, err := nodes[0].app.Repos.Get(ctx, "libs")
	if err != nil {
		t.Fatal(err)
	}
	crec, err := nodes[0].app.Cleanup.Run(ctx, libs, cleanup.TriggerManual, "admin")
	if err != nil || crec.State != "succeeded" {
		t.Fatalf("cleanup run = %+v, %v", crec, err)
	}
	mustDo(t, 404, "GET", a+"/generic/libs/ci.bin", "", admin)
	mustDo(t, 200, "GET", a+"/generic/libs/rel.bin", "", admin) // still pinned by the released build

	// Nothing left to delete: a second run deletes nothing; a reset setting runs nothing.
	if rec, err := nodes[0].app.Cleanup.RunBuilds(ctx, cleanup.TriggerSchedule, cleanup.BuildSystemActor); err != nil ||
		rec.Builds != 0 || rec.Trashed != 0 {
		t.Errorf("second run = %+v, %v", rec, err)
	}
	mustDo(t, 200, "DELETE", a+"/api/v1/system/settings/buildRetention", "", admin)
	if rec, err := nodes[0].app.Cleanup.RunBuilds(ctx, cleanup.TriggerSchedule, cleanup.BuildSystemActor); err != nil || rec != nil {
		t.Errorf("run without a setting = %+v, %v", rec, err)
	}

	// Config as code sets it too, validated the same way.
	var res struct{ Created []string }
	mustDo(t, 200, "POST", a+"/api/v1/system/apply", `
settings:
  buildRetention:
    schedule: {every: 24h, at: "03:00"}
    rules:
      - {builds: ["release-*"], action: keep}
      - {builds: ["**"], olderThan: 30d, exclude: {properties: {retain: "true"}}}
`, admin).json(t, &res)
	if !slices.Contains(res.Created, "setting/buildRetention") {
		t.Errorf("apply = %+v", res)
	}
	var settings map[string]struct {
		Source string
		Value  struct{ Rules []struct{ Builds []string } }
	}
	mustDo(t, 200, "GET", a+"/api/v1/system/settings", "", admin).json(t, &settings)
	if v := settings["buildRetention"]; v.Source != "database" || len(v.Value.Rules) != 2 {
		t.Errorf("applied buildRetention = %+v", v)
	}
	mustDo(t, 400, "POST", a+"/api/v1/system/apply", "settings:\n  buildRetention: {rules: [{builds: [x], action: keep, keepLatest: 1}]}\n", admin)
}
