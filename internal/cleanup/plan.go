// SPDX-License-Identifier: Apache-2.0

// Package cleanup runs each repository's cleanup and retention policy (requirements §3.1): ordered path rules that
// clean up or keep forever, protections, dry-run previews, a scheduled run per repository at a time cluster-wide,
// soft delete to a trash with restore, and an audit entry per deleted artifact naming the rule.
package cleanup

import (
	"cmp"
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
	// coordinates is true when the version comes from a package URL. Artifacts without one are grouped by folder,
	// each file a version ordered by upload time.
	coordinates bool
	prerelease  bool
}

func versionOf(it *Item) pkgVersion {
	if it.PURL != "" {
		if p, err := vuln.ParsePURL(it.PURL); err == nil && p.Version != "" {
			return pkgVersion{key: p.Ecosystem + "\x00" + p.Name, version: p.Version, ecosystem: p.Ecosystem,
				coordinates: true, prerelease: vuln.IsPrerelease(p.Ecosystem, p.Version)}
		}
		if p, err := packageurl.FromString(it.PURL); err == nil && p.Version != "" {
			return pkgVersion{key: p.Type + "\x00" + p.Namespace + "/" + p.Name, version: p.Version, coordinates: true,
				prerelease: vuln.IsPrerelease("", p.Version)}
		}
	}
	return pkgVersion{key: "dir\x00" + path.Dir(it.Path), version: it.Path}
}

// rank returns, for each of the given items, the position of its version among the versions of its package
// present in the set, 0 being the newest. Versions are ordered by the ecosystem's version ordering when every
// version of the package parses, and by their latest upload otherwise.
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
		byVersion := eco[key] != ""
		if byVersion {
			for _, v := range list[1:] {
				if _, ok := vuln.CompareVersions(eco[key], list[0].name, v.name); !ok {
					byVersion = false
					break
				}
			}
		}
		slices.SortFunc(list, func(a, b *ver) int {
			if byVersion {
				if c, _ := vuln.CompareVersions(eco[key], b.name, a.name); c != 0 {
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
		if vers[it].coordinates {
			all = append(all, it)
		}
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
			case vers[it].coordinates && newest[it] == 0 && !rule.AllowDeleteLatest:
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
