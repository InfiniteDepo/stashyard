// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// ProtectVersionUnit is why a version's companion file a rule selected is kept: its main file stays.
const ProtectVersionUnit = "versionInUse"

// reasonVersionUnit is why a companion file no rule selected is deleted.
const reasonVersionUnit = "deleted with its version"

// UnitFile places an artifact in a version unit: the unit's key, and whether it is the unit's main file (the
// payload clients download, such as a Go module's .zip) or a companion (an index or manifest naming it, such as
// the .info and .mod). ok is false for artifacts that are not part of a unit.
type UnitFile func(path string) (key string, main bool, ok bool)

// UnitPlanner returns a planner for formats whose versions span several files that must stay or go together:
// with only some of them, a version is listed but cannot be downloaded. Rules see each file as usual (a payload
// is downloaded far less often than its index), then:
//
//   - a selected companion whose main file stays is kept;
//   - a selected main file takes its companions with it, deleted after it (DependsOn), so a skipped delete of the
//     main file keeps them too;
//   - a main file is kept if a companion is on legal hold or otherwise protected;
//   - a selected companion without a main file (a leftover) is deleted.
func UnitPlanner(file UnitFile) Planner {
	return func(p *repo.CleanupPolicy, items []Item, external map[int64]string, now time.Time) *Plan {
		plan := Compute(p, items, external, now)
		mains := map[string]*Item{}
		companions := map[string][]*Item{}
		for i := range items {
			key, main, ok := file(items[i].Path)
			switch {
			case !ok:
			case main:
				mains[key] = &items[i]
			default:
				companions[key] = append(companions[key], &items[i])
			}
		}
		selected := map[int64]Candidate{}
		for _, c := range plan.Delete {
			selected[c.ID] = c
		}
		var out []Candidate
		for _, c := range plan.Delete {
			key, main, ok := file(c.Path)
			if !ok {
				out = append(out, c)
				continue
			}
			if !main {
				if m := mains[key]; m != nil {
					if _, going := selected[m.ID]; !going {
						plan.Protected[ProtectVersionUnit]++
					}
					continue // goes with its main file, below
				}
				out = append(out, c) // a leftover
				continue
			}
			why := ""
			for _, it := range companions[key] {
				switch {
				case it.Hold:
					why = ProtectLegalHold
				case external[it.ID] != "":
					why = external[it.ID]
				}
				if why != "" {
					break
				}
			}
			if why != "" {
				plan.Protected[why]++
				continue
			}
			out = append(out, c)
			for _, it := range companions[key] {
				reason := reasonVersionUnit
				if sc, ok := selected[it.ID]; ok {
					reason = sc.Reason
				}
				out = append(out, Candidate{Item: *it, Rule: c.Rule, Reason: reason, DependsOn: []int64{c.ID}})
			}
		}
		slices.SortFunc(out, func(a, b Candidate) int { return strings.Compare(a.Path, b.Path) })
		plan.Delete = out
		plan.Artifacts, plan.Bytes = 0, 0
		index := map[string]int{}
		for i := range plan.Rules {
			plan.Rules[i].Artifacts, plan.Rules[i].Bytes = 0, 0
			index[plan.Rules[i].Rule] = i
		}
		for _, c := range out {
			i, ok := index[c.Rule]
			if !ok {
				plan.Rules = append(plan.Rules, RuleSummary{Rule: c.Rule, Action: repo.CleanupDelete})
				i = len(plan.Rules) - 1
				index[c.Rule] = i
			}
			plan.Rules[i].Artifacts++
			plan.Rules[i].Bytes += c.Size
			plan.Artifacts++
			plan.Bytes += c.Size
		}
		return plan
	}
}
