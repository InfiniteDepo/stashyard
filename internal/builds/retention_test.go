// SPDX-License-Identifier: Apache-2.0

package builds_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/repo"
)

var planNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// build returns a closed build recorded and closed age ago, with id ordering its record time.
func build(id int64, name string, age time.Duration) *builds.Build {
	at := planNow.Add(-age)
	return &builds.Build{ID: id, Name: name, Number: name + "-" + string(rune('0'+id%10)), CreatedAt: at,
		FinishedAt: &at, ClosedAt: &at, Closed: true}
}

func retention(t *testing.T, js string) *repo.BuildRetention {
	t.Helper()
	var p repo.BuildRetention
	if err := json.Unmarshal([]byte(js), &p); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	return &p
}

func deleted(p *builds.RetentionPlan) []int64 {
	var ids []int64
	for _, c := range p.Delete {
		ids = append(ids, c.Build.ID)
	}
	slices.Sort(ids)
	return ids
}

const day = 24 * time.Hour

// TestPlanRetentionRules: the first rule whose patterns match a build's name decides; a build no rule matches is
// kept; olderThan counts from the finish time, or the record time of an open build.
func TestPlanRetentionRules(t *testing.T) {
	p := retention(t, `{"rules":[
		{"builds":["release-*"],"action":"keep"},
		{"name":"nightlies","builds":["nightly-*","release-*"],"olderThan":"30d","deleteArtifacts":true},
		{"builds":["**"],"olderThan":"90d","exclude":{"open":false}}]}`)
	open := build(6, "app", 100*day)
	open.Closed, open.FinishedAt, open.ClosedAt = false, nil, nil
	closedLate := build(7, "nightly-b", 50*day)
	recent := planNow.Add(-day)
	closedLate.ClosedAt = &recent
	// The client's finishedAt does not count: closed 10 days ago, claiming to have finished 400 days ago.
	backdated := build(9, "nightly-c", 10*day)
	longAgo := planNow.Add(-400 * day)
	backdated.FinishedAt = &longAgo
	all := []*builds.Build{
		build(1, "release-a", 400*day), // kept by the first rule
		build(2, "nightly-a", 40*day),
		build(3, "nightly-a", 10*day),
		build(4, "app", 100*day),
		build(5, "app", 60*day),
		open,       // open, but this rule deletes open builds
		closedLate, // recorded long ago, closed yesterday
		backdated,
		build(8, "other", 400*day),
	}
	plan := builds.PlanRetention(p, all, planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{2, 4, 6, 8}) {
		t.Fatalf("deleted %v", got)
	}
	if plan.Scanned != 9 || plan.Builds != 4 || plan.Kept != 1 {
		t.Errorf("plan = %+v", plan)
	}
	byID := map[int64]builds.RetentionCandidate{}
	for _, c := range plan.Delete {
		byID[c.Build.ID] = c
	}
	if c := byID[2]; c.Rule != "nightlies" || !c.DeleteArtifacts || c.Reason != "closed 40d ago" {
		t.Errorf("nightly candidate = %+v", c)
	}
	if c := byID[6]; c.Rule != "rule 3" || c.DeleteArtifacts || c.Reason != "recorded 100d ago" {
		t.Errorf("open candidate = %+v", c)
	}
	want := []builds.RetentionSummary{{Rule: "rule 1", Action: "keep", Matched: 1},
		{Rule: "nightlies", Action: "delete", Matched: 4, Builds: 1},
		{Rule: "rule 3", Action: "delete", Matched: 4, Builds: 3}}
	if !slices.Equal(plan.Rules, want) {
		t.Errorf("rules = %+v", plan.Rules)
	}
	if plan := builds.PlanRetention(nil, all, planNow); plan.Builds != 0 || plan.Scanned != 9 {
		t.Errorf("no setting: %+v", plan)
	}
}

// TestPlanRetentionKeepLatest: keepLatest never deletes the N most recently recorded builds of each name, alone or
// with olderThan (both must hold), and ranks excluded builds too.
func TestPlanRetentionKeepLatest(t *testing.T) {
	var all []*builds.Build
	for i := range int64(5) {
		all = append(all, build(10+i, "a", time.Duration(5-i)*day)) // 10 oldest .. 14 newest
		all = append(all, build(20+i, "b", time.Duration(50-i)*day))
	}
	plan := builds.PlanRetention(retention(t, `{"rules":[{"builds":["*"],"keepLatest":3}]}`), all, planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{10, 11, 20, 21}) {
		t.Errorf("keepLatest 3: deleted %v", got)
	}
	if !strings.Contains(plan.Delete[0].Reason, "older than the 3 newest builds of a") {
		t.Errorf("reason = %q", plan.Delete[0].Reason)
	}
	plan = builds.PlanRetention(retention(t, `{"rules":[{"builds":["*"],"keepLatest":2,"olderThan":"30d"}]}`), all,
		planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{20, 21, 22}) {
		t.Errorf("keepLatest 2 and olderThan 30d: deleted %v", got)
	}
	// The newest build is open: it is kept by the exclusion and still counts as one of the newest.
	all[8].Closed = false
	plan = builds.PlanRetention(retention(t, `{"rules":[{"builds":["a"],"keepLatest":1}]}`), all, planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{10, 11, 12, 13}) || plan.Excluded[builds.ExcludeOpen] != 0 {
		t.Errorf("keepLatest 1 with the newest open: deleted %v, excluded %v", got, plan.Excluded)
	}
	// Builds recorded at the same time are ranked by id.
	same := []*builds.Build{build(1, "c", day), build(2, "c", day)}
	plan = builds.PlanRetention(retention(t, `{"rules":[{"builds":["c"],"keepLatest":1}]}`), same, planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{1}) {
		t.Errorf("same record time: deleted %v", got)
	}
}

// TestPlanRetentionExclusions: each exclusion keeps a build a delete rule selected, and is counted.
func TestPlanRetentionExclusions(t *testing.T) {
	released := build(1, "app", 100*day)
	released.Statuses = map[string]string{"libs-staging": "staged", "libs-release": "released"}
	staged := build(2, "app", 100*day)
	staged.Statuses = map[string]string{"libs-staging": "staged"}
	retained := build(3, "app", 100*day)
	retained.Properties = map[string]string{"retain": "true"}
	otherValue := build(4, "app", 100*day)
	otherValue.Properties = map[string]string{"retain": "false"}
	open := build(5, "app", 100*day)
	open.Closed, open.FinishedAt, open.ClosedAt = false, nil, nil
	plain := build(6, "app", 100*day)
	all := []*builds.Build{released, staged, retained, otherValue, open, plain}

	plan := builds.PlanRetention(retention(t, `{"rules":[{"builds":["app"],"olderThan":"30d","exclude":{
		"promotionStatus":["released"],"properties":{"retain":"true"}}}]}`), all, planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{2, 4, 6}) {
		t.Errorf("deleted %v", got)
	}
	want := map[string]int{builds.ExcludePromotion: 1, builds.ExcludeProperty: 1, builds.ExcludeOpen: 1}
	if len(plan.Excluded) != len(want) {
		t.Errorf("excluded = %v", plan.Excluded)
	}
	for k, v := range want {
		if plan.Excluded[k] != v {
			t.Errorf("excluded = %v", plan.Excluded)
		}
	}
	// Without exclusions open builds are still kept; open: false deletes them.
	plan = builds.PlanRetention(retention(t, `{"rules":[{"builds":["app"],"olderThan":"30d"}]}`), all, planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{1, 2, 3, 4, 6}) {
		t.Errorf("no exclusions: deleted %v", got)
	}
	plan = builds.PlanRetention(retention(t, `{"rules":[{"builds":["app"],"olderThan":"30d","exclude":{"open":false}}]}`),
		all, planNow)
	if got := deleted(plan); !slices.Equal(got, []int64{1, 2, 3, 4, 5, 6}) {
		t.Errorf("open: false: deleted %v", got)
	}
}

func TestBuildRetentionValidate(t *testing.T) {
	for _, js := range []string{
		`{"rules":[{"builds":["app"]}]}`,                                            // deletes every build of a name
		`{"rules":[{"builds":["app"],"action":"delete","exclude":{"open":false}}]}`, // still no criterion
		`{"rules":[{"builds":[],"olderThan":"1d"}]}`,
		`{"rules":[{"builds":[""],"olderThan":"1d"}]}`,
		`{"rules":[{"builds":["**.jar"],"olderThan":"1d"}]}`,
		`{"rules":[{"builds":["app"],"action":"keep","olderThan":"1d"}]}`,
		`{"rules":[{"builds":["app"],"action":"keep","deleteArtifacts":true}]}`,
		`{"rules":[{"builds":["app"],"action":"purge","olderThan":"1d"}]}`,
		`{"rules":[{"builds":["app"],"keepLatest":-1}]}`,
		`{"rules":[{"builds":["app"],"olderThan":"1d","exclude":{"promotionStatus":[""]}}]}`,
		`{"rules":[{"builds":["app"],"olderThan":"1d","exclude":{"properties":{"":"x"}}}]}`,
		`{"schedule":{"at":"25:00"},"rules":[]}`,
		`{"schedule":{"every":"10m"},"rules":[]}`,
	} {
		var p repo.BuildRetention
		if err := json.Unmarshal([]byte(js), &p); err != nil {
			t.Fatal(err)
		}
		if err := p.Validate(); err == nil {
			t.Errorf("%s: valid", js)
		}
	}
	retention(t, `{"schedule":{"every":"24h","at":"03:00"},"rules":[{"builds":["release-*"],"action":"keep"},
		{"builds":["nightly-*"],"keepLatest":10},{"builds":["**"],"action":"delete","olderThan":"30d"}]}`)
}

// TestDeleteUnchanged: a retention run deletes a build only if it is as planned: an added artifact, a close or a
// promotion since keeps it. The delete lifts the build's pins and records in the same transaction.
func TestDeleteUnchanged(t *testing.T) {
	e := setup(t)
	lib := e.repo("lib")
	e.put(lib, "a.bin", "a")
	e.put(lib, "b.bin", "b")
	listed := func(n string) *builds.Build {
		t.Helper()
		list, err := e.s.List(e.ctx, "app", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range list {
			if b.Number == n {
				return b
			}
		}
		t.Fatalf("build %s not listed", n)
		return nil
	}
	recorded := 0
	also := func(pgx.Tx) error { recorded++; return nil }
	try := func(b *builds.Build, expect []builds.Pin) bool {
		t.Helper()
		ok, err := e.s.DeleteUnchanged(e.ctx, b, expect, also)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "1"}, "ci", []builds.Pin{pin(lib, "a.bin")}, nil, false); err != nil {
		t.Fatal(err)
	}
	planned, expect := listed("1"), e.expect("1")
	// An artifact added since planning.
	if _, err := e.s.Add(e.ctx, "app", "1", []builds.Pin{pin(lib, "b.bin")}, nil); err != nil {
		t.Fatal(err)
	}
	if try(planned, expect) {
		t.Fatal("deleted a build with an artifact added since planning")
	}
	// Closed since planning.
	planned, expect = listed("1"), e.expect("1")
	if _, err := e.s.Close(e.ctx, "app", "1", nil); err != nil {
		t.Fatal(err)
	}
	if try(planned, expect) {
		t.Fatal("deleted a build closed since planning")
	}
	// Promoted since planning.
	planned, expect = listed("1"), e.expect("1")
	qa := e.repo("qa")
	if _, err := e.s.Promote(e.ctx, "app", "1", expect, target(qa), "staged", builds.Copy, "", "ci"); err != nil {
		t.Fatal(err)
	}
	if try(planned, expect) || recorded != 0 {
		t.Fatal("deleted a build promoted since planning")
	}
	// Unchanged: deleted, pins lifted, recorded once; a second try finds it gone.
	planned, expect = listed("1"), e.expect("1")
	if !try(planned, expect) || recorded != 1 || e.refs(lib, "a.bin") != 0 || e.refs(lib, "b.bin") != 0 {
		t.Fatalf("unchanged build: recorded %d, refs %d %d", recorded, e.refs(lib, "a.bin"), e.refs(lib, "b.bin"))
	}
	if try(planned, expect) || recorded != 1 {
		t.Fatal("deleted a build twice")
	}
}
