// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func init() { cleanup.RegisterPlanner(Name, planCleanup) }

// conanFile is where a stored file sits: its reference, recipe revision and, for a package file, package ID and
// revision.
type conanFile struct {
	ref               ref
	rrev, pkgid, prev string
	file              string
}

func parseFile(p string) (conanFile, bool) {
	parts := strings.Split(p, "/")
	switch {
	case len(parts) == 7 && parts[5] == "export":
		return conanFile{ref: ref{parts[0], parts[1], parts[2], parts[3]}, rrev: parts[4], file: parts[6]}, true
	case len(parts) == 9 && parts[5] == "package":
		return conanFile{ref: ref{parts[0], parts[1], parts[2], parts[3]}, rrev: parts[4], pkgid: parts[6], prev: parts[7], file: parts[8]}, true
	}
	return conanFile{}, false
}

// recipeUnit is a recipe revision's directory; packageUnit a package revision's.
func (f conanFile) recipeUnit() string { return f.ref.path() + "/" + f.rrev + "/" }
func (f conanFile) packageUnit() string {
	return f.ref.path() + "/" + f.rrev + "/package/" + f.pkgid + "/" + f.prev + "/"
}

// versionPURL ranks versions of a recipe per name, user and channel, in ConanCenter's version order.
func (f conanFile) versionPURL() string {
	return "pkg:conan/" + url.PathEscape(f.ref.name+"~"+f.ref.user+"~"+f.ref.channel) + "@" + url.PathEscape(f.ref.version)
}

// revisionPURL ranks recipe revisions within a reference, and package revisions within a recipe revision's
// package, by upload time (revisions are hashes: no version order applies).
func (f conanFile) revisionPURL() string {
	ns := []string{f.ref.name, f.ref.version, f.ref.user, f.ref.channel}
	name, rev := "recipe", f.rrev
	if f.pkgid != "" {
		ns, name, rev = append(ns, f.rrev, f.pkgid), "package", f.prev
	}
	for i := range ns {
		ns[i] = url.PathEscape(ns[i])
	}
	return "pkg:conan-revision/" + strings.Join(ns, "/") + "/" + name + "@" + url.PathEscape(rev)
}

// planCleanup plans a Conan repository's cleanup. Rules rank recipes twice: their versions per name, user and
// channel (keeping the newest versions), and their revisions per reference and per package (keeping the newest
// revisions); a file either ranking selects is a candidate. Revisions then go whole: a recipe revision when its
// conanmanifest.txt is selected, with every file and package below it, and a package revision when its own
// manifest is; a selected file whose revision stays is kept. The newest revision of the newest version is never
// deleted unless a rule allows deleting the latest.
func planCleanup(p *repo.CleanupPolicy, items []cleanup.Item, external map[int64]string, now time.Time) *cleanup.Plan {
	byVersion := slices.Clone(items)
	byRevision := slices.Clone(items)
	files := make(map[int64]conanFile, len(items))
	for i := range items {
		f, ok := parseFile(items[i].Path)
		if !ok {
			continue
		}
		files[items[i].ID] = f
		byVersion[i].PURL = f.versionPURL()
		byRevision[i].PURL = f.revisionPURL()
	}
	plan := cleanup.Compute(p, byVersion, external, now)
	second := cleanup.Compute(p, byRevision, external, now)
	selected := map[int64]cleanup.Candidate{}
	for _, c := range append(plan.Delete, second.Delete...) {
		if _, ok := selected[c.ID]; !ok {
			selected[c.ID] = c
		}
	}
	units := map[string][]*cleanup.Item{}     // recipe and package revision directories: their files
	recipes := map[string]*cleanup.Item{}     // recipe revision directories: their manifests
	packageRevs := map[string]*cleanup.Item{} // package revision directories: their manifests
	for i := range items {
		f, ok := files[items[i].ID]
		if !ok {
			continue
		}
		units[f.recipeUnit()] = append(units[f.recipeUnit()], &items[i]) // a recipe revision takes its packages
		if f.pkgid != "" {
			units[f.packageUnit()] = append(units[f.packageUnit()], &items[i])
		}
		switch {
		case f.file == manifest && f.pkgid == "":
			recipes[f.recipeUnit()] = &items[i]
		case f.file == manifest:
			packageRevs[f.packageUnit()] = &items[i]
		}
	}
	held := func(unit string) string {
		for _, it := range units[unit] {
			switch {
			case it.Hold:
				return cleanup.ProtectLegalHold
			case external[it.ID] != "":
				return external[it.ID]
			}
		}
		return ""
	}
	going := map[int64]cleanup.Candidate{}
	take := func(unit string, main cleanup.Candidate) {
		going[main.ID] = main
		for _, it := range units[unit] {
			if _, ok := going[it.ID]; ok {
				continue
			}
			reason := "deleted with its revision"
			if sc, ok := selected[it.ID]; ok {
				reason = sc.Reason
			}
			going[it.ID] = cleanup.Candidate{Item: *it, Rule: main.Rule, Reason: reason, DependsOn: []int64{main.ID}}
		}
	}
	// Recipe revisions first: a package's own decision does not matter once its recipe revision goes.
	for _, set := range []map[string]*cleanup.Item{recipes, packageRevs} {
		for unit, m := range set {
			c, ok := selected[m.ID]
			if !ok {
				continue
			}
			if _, ok := going[m.ID]; ok {
				continue
			}
			if why := held(unit); why != "" {
				plan.Protected[why]++
				continue
			}
			take(unit, c)
		}
	}
	var out []cleanup.Candidate
	for id, c := range selected {
		if _, ok := going[id]; ok {
			continue
		}
		if _, isConan := files[id]; isConan {
			plan.Protected[cleanup.ProtectVersionUnit]++ // its revision stays
			continue
		}
		out = append(out, c) // not a recipe or package file
	}
	for _, c := range going {
		out = append(out, c)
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
