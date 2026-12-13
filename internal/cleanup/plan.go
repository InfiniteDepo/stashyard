// SPDX-License-Identifier: Apache-2.0

// Package cleanup runs each repository's cleanup and retention policy (requirements §3.1): ordered path rules that
// clean up or keep forever, protections, dry-run previews, a scheduled run per repository at a time cluster-wide,
// soft delete to a trash with restore, and an audit entry per deleted artifact naming the rule.
package cleanup

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Protection reasons: why an artifact a rule selected is kept anyway.
const (
	ProtectLegalHold = "legalHold"
	ProtectNewest    = "newestVersion"
	// ProtectRelease keeps artifacts referenced by a virtual repository release.
	ProtectRelease = "virtualRelease"
)

// Item is an artifact as the planner sees it.
type Item struct {
	ID             int64      `json:"-"`
	Path           string     `json:"path"`
	Digest         string     `json:"digest"`
	Size           int64      `json:"size"`
	Updated        time.Time  `json:"uploadedAt"`
	LastDownloaded *time.Time `json:"lastDownloadedAt,omitempty"`
	PURL           string     `json:"purl,omitempty"`
	Hold           bool       `json:"-"`
	// InRelease is set for artifacts a virtual repository release references.
	InRelease bool `json:"-"`
	// Meta is the artifact's metadata, for format planners.
	Meta json.RawMessage `json:"-"`
}

func (it *Item) lastUsed() time.Time {
	if it.LastDownloaded != nil && it.LastDownloaded.After(it.Updated) {
		return *it.LastDownloaded
	}
	return it.Updated
}

// Candidate is an artifact the plan deletes, with the rule and the reason.
type Candidate struct {
	Item
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	// DependsOn lists the IDs of candidates that reference this one. A run deletes it only after all of them, and
	// skips it if any of them is skipped, so nothing kept ever points at a deleted artifact.
	DependsOn []int64 `json:"-"`
}

// RuleSummary counts what one rule deletes.
type RuleSummary struct {
	Rule      string `json:"rule"`
	Action    string `json:"action"`
	Matched   int    `json:"matched"`
	Artifacts int    `json:"artifacts"`
	Bytes     int64  `json:"bytes"`
}

// Plan is what a run deletes and what it keeps.
type Plan struct {
	Delete []Candidate `json:"-"`
	// Scanned is the number of artifacts considered.
	Scanned int `json:"scanned"`
	// Artifacts and Bytes are what the plan deletes.
	Artifacts int   `json:"artifacts"`
	Bytes     int64 `json:"bytes"`
	// KeptForever counts artifacts under keep rules (or a keep default).
	KeptForever int `json:"keptForever"`
	// Protected counts artifacts a cleanup rule selected but a protection kept, by reason.
	Protected map[string]int `json:"protected"`
	Rules     []RuleSummary  `json:"rules"`
}

// pkgVersion identifies an artifact's package and version for "keep the newest N" and newest-version protection.
type pkgVersion struct {
	key, version, ecosystem string
	prerelease              bool
}

// fallbackEcosystems are the version schemes of package URL types the vulnerability gate cannot place (pkg:deb,
// pkg:apk, pkg:rpm without a distro qualifier, pkg:conda, pkg:terraform and pkg:cocoapods, which OSV has no
// ecosystem for). Their versions are kept per folder and arch (see distroScope): a Terraform module's folder names
// its system, a provider's its registry. CocoaPods versions order as RubyGems versions do (CocoaPods compares
// versions with Gem::Version), as Vagrant box versions do. Ansible collection versions are semantic versions
// (ordered as crates.io's), kept per collection folder.
var fallbackEcosystems = map[string]string{"deb": "Debian", "apk": "Alpine", "rpm": "Red Hat", "conda": "conda", "terraform": "Terraform",
	"cocoapods": "RubyGems", "ansible": "crates.io", "vagrant": "RubyGems"}

// unscopedTypes are fallback types whose folder names the version itself (a pod's <Name>/<version>/), so it
// cannot scope versions.
var unscopedTypes = map[string]bool{"cocoapods": true}

// folderScopedTypes are package URL types the vulnerability gate places whose versions are still kept per folder:
// a CRAN repository's directories hold source packages and binaries for each R version, and a package's newest
// binary for one R version says nothing of another; a Swift release's package URL names the source repository its
// uploader gives, so its folder (<scope>/<name>) keeps one package's releases from counting against another's.
var folderScopedTypes = map[string]bool{"cran": true, "swift": true}

// qualifierScopedTypes are package URL types whose versions are kept per value of a qualifier: a Hugging Face
// dataset and a model with the same ID are different repositories (repository_type).
var qualifierScopedTypes = map[string]string{"huggingface": "repository_type"}

// distroScope is what else tells versions of a distribution, conda or Terraform package apart: its folder (the
// distribution or branch and component, a module's system, a provider's registry), architecture and operating
// system (a provider's builds), so that keeping the newest versions keeps them in each, and never deletes the only
// copy in one because another has newer ones.
func distroScope(it *Item, p packageurl.PackageURL) string {
	if q, ok := qualifierScopedTypes[p.Type]; ok {
		return "\x00" + p.Qualifiers.Map()[q]
	}
	if folderScopedTypes[p.Type] {
		return "\x00" + path.Dir(it.Path)
	}
	if p.Type == "vagrant" {
		// <org>/<name>/<version>/<provider>/<architecture>.box: a box's versions are kept per provider and
		// architecture, so a newer version for one never deletes the only box for another.
		return "\x00" + path.Base(path.Dir(it.Path)) + "\x00" + path.Base(it.Path)
	}
	if _, ok := fallbackEcosystems[p.Type]; !ok || unscopedTypes[p.Type] {
		return ""
	}
	q := p.Qualifiers.Map()
	return "\x00" + path.Dir(it.Path) + "\x00" + q["arch"] + "\x00" + q["os"]
}

func versionOf(it *Item) pkgVersion {
	if it.PURL != "" {
		pu, puErr := packageurl.FromString(it.PURL)
		scope := ""
		if puErr == nil {
			scope = distroScope(it, pu)
		}
		if p, err := vuln.ParsePURL(it.PURL); err == nil && p.Version != "" {
			return pkgVersion{key: p.Ecosystem + "\x00" + p.Name + scope, version: p.Version, ecosystem: p.Ecosystem,
				prerelease: vuln.IsPrerelease(p.Ecosystem, p.Version)}
		}
		if p := pu; puErr == nil && p.Version != "" {
			// Distribution packages without a release (the vulnerability gate cannot place them) still order by
			// their own version scheme.
			eco := fallbackEcosystems[p.Type]
			v := p.Version
			// RPM carries the epoch as a qualifier; it orders before the version (1:1.0 is newer than 2.0).
			if e := p.Qualifiers.Map()["epoch"]; p.Type == "rpm" && e != "" && e != "0" && !strings.Contains(v, ":") {
				v = e + ":" + v
			}
			return pkgVersion{key: p.Type + "\x00" + p.Namespace + "/" + p.Name + scope, version: v, ecosystem: eco,
				prerelease: vuln.IsPrerelease(eco, v)}
		}
	}
	// Without coordinates, each file in a folder is a version of the folder, ordered by upload time.
	return pkgVersion{key: "dir\x00" + path.Dir(it.Path), version: it.Path}
}

// rank returns, for each of the given items, the position of its version among the versions of its package
// present in the set, 0 being the newest. Versions that parse in the ecosystem's scheme are ordered by version and
// come first; the others follow by their latest upload. Artifacts without coordinates are grouped by folder.
func rank(items []*Item, vers map[*Item]pkgVersion) map[*Item]int {
	type ver struct {
		name   string
		latest time.Time
	}
	byPkg := map[string]map[string]*ver{}
	eco := map[string]string{}
	for _, it := range items {
		v := vers[it]
		m := byPkg[v.key]
		if m == nil {
			m = map[string]*ver{}
			byPkg[v.key] = m
			eco[v.key] = v.ecosystem
		}
		e := m[v.version]
		if e == nil {
			e = &ver{name: v.version}
			m[v.version] = e
		}
		if it.Updated.After(e.latest) {
			e.latest = it.Updated
		}
	}
	pos := map[string]map[string]int{}
	for key, m := range byPkg {
		list := make([]*ver, 0, len(m))
		for _, v := range m {
			list = append(list, v)
		}
		e := eco[key]
		parses := make(map[*ver]bool, len(list))
		if e != "" {
			for _, v := range list {
				_, parses[v] = vuln.CompareVersions(e, v.name, v.name)
			}
		}
		// Versions that parse come first, newest version first; the rest follow, newest upload first. One odd
		// version string must not reorder the whole package by upload time.
		slices.SortFunc(list, func(a, b *ver) int {
			if parses[a] != parses[b] {
				if parses[a] {
					return -1
				}
				return 1
			}
			if parses[a] {
				if c, _ := vuln.CompareVersions(e, b.name, a.name); c != 0 {
					return c
				}
			}
			if c := b.latest.Compare(a.latest); c != 0 {
				return c
			}
			return strings.Compare(b.name, a.name)
		})
		p := make(map[string]int, len(list))
		for i, v := range list {
			p[v.name] = i
		}
		pos[key] = p
	}
	out := make(map[*Item]int, len(items))
	for _, it := range items {
		v := vers[it]
		out[it] = pos[v.key][v.version]
	}
	return out
}

// Compute plans a run of policy p over items at time now. external maps artifact ids to protection reasons
// supplied by the format (for example layers of a kept image).
func Compute(p *repo.CleanupPolicy, items []Item, external map[int64]string, now time.Time) *Plan {
	plan := &Plan{Scanned: len(items), Protected: map[string]int{}, Rules: []RuleSummary{}}
	if p == nil {
		p = &repo.CleanupPolicy{}
	}
	rules := p.Rules
	members := make([][]*Item, len(rules))
	var defaults []*Item
	vers := make(map[*Item]pkgVersion, len(items))
	all := make([]*Item, 0, len(items))
	for i := range items {
		it := &items[i]
		vers[it] = versionOf(it)
		all = append(all, it)
		matched := false
		for r := range rules {
			if rules[r].Matches(it.Path) {
				members[r] = append(members[r], it)
				matched = true
				break
			}
		}
		if !matched {
			defaults = append(defaults, it)
		}
	}
	newest := rank(all, vers)

	apply := func(rule *repo.CleanupRule, index int, set []*Item) {
		sum := RuleSummary{Rule: rule.Label(index), Action: rule.Action, Matched: len(set)}
		defer func() { plan.Rules = append(plan.Rules, sum) }()
		if rule.Action != repo.CleanupDelete {
			plan.KeptForever += len(set)
			return
		}
		pool := set
		if rule.PrereleaseOnly {
			pool = nil
			for _, it := range set {
				if vers[it].prerelease {
					pool = append(pool, it)
				}
			}
		}
		var ranks map[*Item]int
		if rule.KeepLatest > 0 {
			ranks = rank(pool, vers)
		}
		type pick struct {
			it      *Item
			reasons []string
		}
		var picks []pick
		for _, it := range pool {
			var why []string
			if rule.PrereleaseOnly {
				why = append(why, "pre-release "+vers[it].version)
			}
			if rule.OlderThan > 0 {
				age := now.Sub(it.Updated)
				if age < rule.OlderThan.Std() {
					continue
				}
				why = append(why, "uploaded "+days(age)+" ago")
			}
			if rule.NotDownloadedFor > 0 {
				idle := now.Sub(it.lastUsed())
				if idle < rule.NotDownloadedFor.Std() {
					continue
				}
				if it.LastDownloaded == nil {
					why = append(why, "never downloaded")
				} else {
					why = append(why, "not downloaded for "+days(idle))
				}
			}
			if rule.KeepLatest > 0 {
				if ranks[it] < rule.KeepLatest {
					continue
				}
				why = append(why, fmt.Sprintf("older than the %d newest versions", rule.KeepLatest))
			}
			picks = append(picks, pick{it, why})
		}
		protected := func(it *Item) bool {
			reason := ""
			switch {
			case it.Hold:
				reason = ProtectLegalHold
			case external[it.ID] != "":
				reason = external[it.ID]
			case newest[it] == 0 && !rule.AllowDeleteLatest:
				reason = ProtectNewest
			}
			if reason != "" {
				plan.Protected[reason]++
			}
			return reason != ""
		}
		take := func(pk pick) {
			plan.Delete = append(plan.Delete, Candidate{Item: *pk.it, Rule: sum.Rule, Reason: strings.Join(pk.reasons, "; ")})
			sum.Artifacts++
			sum.Bytes += pk.it.Size
		}
		if rule.MaxSize <= 0 {
			for _, pk := range picks {
				if !protected(pk.it) {
					take(pk)
				}
			}
			return
		}
		var total int64
		for _, it := range set {
			total += it.Size
		}
		slices.SortFunc(picks, func(a, b pick) int {
			return cmp.Or(a.it.lastUsed().Compare(b.it.lastUsed()), cmp.Compare(a.it.ID, b.it.ID))
		})
		for _, pk := range picks {
			if total <= int64(rule.MaxSize) {
				break
			}
			if protected(pk.it) {
				continue
			}
			pk.reasons = append(pk.reasons, "least recently used beyond maxSize "+rule.MaxSize.String())
			take(pk)
			total -= pk.it.Size
		}
	}
	for r := range rules {
		apply(&rules[r], r, members[r])
	}
	if p.Default != nil {
		apply(p.Default, -1, defaults)
	} else {
		plan.Rules = append(plan.Rules, RuleSummary{Rule: "default", Action: repo.CleanupKeep, Matched: len(defaults)})
	}
	slices.SortFunc(plan.Delete, func(a, b Candidate) int { return strings.Compare(a.Path, b.Path) })
	for _, c := range plan.Delete {
		plan.Artifacts++
		plan.Bytes += c.Size
	}
	return plan
}

func days(d time.Duration) string {
	if d < 48*time.Hour {
		return d.Truncate(time.Minute).String()
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}
