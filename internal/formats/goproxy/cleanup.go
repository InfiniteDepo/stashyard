// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Protection reason and candidate reason of a version's .info and .mod.
const (
	protectVersionFiles = "moduleVersionInUse"
	reasonVersionFiles  = "the version's .zip is deleted"
)

func init() { cleanup.RegisterPlanner(Name, planCleanup) }

// versionFile splits a stored version file into the version's key (its path without the extension) and the
// extension. ok is false for other paths.
func versionFile(p string) (key, ext string, ok bool) {
	if !strings.Contains(p, "/@v/") {
		return "", "", false
	}
	for _, e := range []string{".zip", ".info", ".mod"} {
		if k, found := strings.CutSuffix(p, e); found {
			return k, e, true
		}
	}
	return "", "", false
}

// planCleanup plans a cleanup with the default rules, then treats a version's .info, .mod and .zip as one unit: rules
// see each file (a .zip is fetched far less often than its .info), but a version goes only with its .zip. A
// selected .info or .mod whose .zip stays is kept; a selected .zip takes its .info and .mod with it, and is kept if
// either is on legal hold or otherwise protected. The .info and .mod are deleted after the .zip, and kept if that
// delete is skipped, so a listed version always has its .zip.
func planCleanup(p *repo.CleanupPolicy, items []cleanup.Item, external map[int64]string, now time.Time) *cleanup.Plan {
	plan := cleanup.Compute(p, items, external, now)
	files := map[string]map[string]*cleanup.Item{}
	for i := range items {
		if k, ext, ok := versionFile(items[i].Path); ok {
			if files[k] == nil {
				files[k] = map[string]*cleanup.Item{}
			}
			files[k][ext] = &items[i]
		}
	}
	selected := map[int64]cleanup.Candidate{}
	for _, c := range plan.Delete {
		selected[c.ID] = c
	}
	kept := func(it *cleanup.Item) string {
		switch {
		case it.Hold:
			return cleanup.ProtectLegalHold
		case external[it.ID] != "":
			return external[it.ID]
		}
		return ""
	}
	var out []cleanup.Candidate
	for _, c := range plan.Delete {
		k, ext, ok := versionFile(c.Path)
		if !ok {
			out = append(out, c)
			continue
		}
		zip := files[k][".zip"]
		switch {
		case ext != ".zip" && zip != nil:
			if _, going := selected[zip.ID]; !going {
				plan.Protected[protectVersionFiles]++ // the version stays: keep its .info and .mod
			}
			continue // added with the .zip
		case ext != ".zip":
			out = append(out, c) // a leftover without its .zip
			continue
		}
		var companions []*cleanup.Item
		why := ""
		for _, e := range []string{".info", ".mod"} {
			if it := files[k][e]; it != nil {
				if why = kept(it); why != "" {
					break
				}
				companions = append(companions, it)
			}
		}
		if why != "" {
			plan.Protected[why]++ // a protected .info or .mod keeps the whole version
			continue
		}
		out = append(out, c)
		for _, it := range companions {
			reason := reasonVersionFiles
			if sc, ok := selected[it.ID]; ok {
				reason = sc.Reason
			}
			out = append(out, cleanup.Candidate{Item: *it, Rule: c.Rule, Reason: reason, DependsOn: []int64{c.ID}})
		}
	}
	slices.SortFunc(out, func(a, b cleanup.Candidate) int { return strings.Compare(a.Path, b.Path) })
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
			plan.Rules = append(plan.Rules, cleanup.RuleSummary{Rule: c.Rule, Action: repo.CleanupDelete})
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
