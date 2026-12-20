// SPDX-License-Identifier: Apache-2.0

package builds

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Exclusion reasons: why a build a delete rule selected is kept anyway.
const (
	ExcludeOpen      = "open"
	ExcludePromotion = "promotionStatus"
	ExcludeProperty  = "property"
)

// RetentionCandidate is a build a retention plan deletes, with the rule and the reason.
type RetentionCandidate struct {
	Name            string `json:"name"`
	Number          string `json:"number"`
	Rule            string `json:"rule"`
	Reason          string `json:"reason"`
	DeleteArtifacts bool   `json:"deleteArtifacts"`
	// Build is the build as planned: the run deletes it only if it is unchanged.
	Build *Build `json:"-"`
}

// RetentionSummary counts what one rule matched and deletes.
type RetentionSummary struct {
	Rule    string `json:"rule"`
	Action  string `json:"action"`
	Matched int    `json:"matched"`
	Builds  int    `json:"builds"`
}

// RetentionPlan is what a retention run deletes and keeps.
type RetentionPlan struct {
	Delete []RetentionCandidate `json:"-"`
	// Scanned is the number of builds considered; Builds the number the plan deletes.
	Scanned int `json:"scanned"`
	Builds  int `json:"builds"`
	// Kept counts builds under keep rules.
	Kept int `json:"kept"`
	// Excluded counts builds a delete rule selected but an exclusion kept, by reason.
	Excluded map[string]int     `json:"excluded"`
	Rules    []RetentionSummary `json:"rules"`
}

// PlanRetention plans a retention run of p over all builds at time now. It is pure: the run and the preview call
// it on the builds as listed.
func PlanRetention(p *repo.BuildRetention, all []*Build, now time.Time) *RetentionPlan {
	plan := &RetentionPlan{Scanned: len(all), Excluded: map[string]int{}, Rules: []RetentionSummary{}}
	if p == nil {
		return plan
	}
	members := make([][]*Build, len(p.Rules))
	for _, b := range all {
		for i := range p.Rules {
			if pathmatch.Any(p.Rules[i].Builds, b.Name) {
				members[i] = append(members[i], b)
				break
			}
		}
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		sum := RetentionSummary{Rule: r.Label(i), Action: repo.BuildRetentionDelete, Matched: len(members[i])}
		if r.Action == repo.BuildRetentionKeep {
			sum.Action = repo.BuildRetentionKeep
			plan.Kept += len(members[i])
			plan.Rules = append(plan.Rules, sum)
			continue
		}
		// Rank each name's builds, newest record first. All builds of a name meet the same rule.
		rank := map[*Build]int{}
		if r.KeepLatest > 0 {
			byName := map[string][]*Build{}
			for _, b := range members[i] {
				byName[b.Name] = append(byName[b.Name], b)
			}
			for _, list := range byName {
				slices.SortFunc(list, func(a, b *Build) int {
					return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID))
				})
				for n, b := range list {
					rank[b] = n
				}
			}
		}
		for _, b := range members[i] {
			var why []string
			if r.OlderThan > 0 {
				at := b.CreatedAt
				if b.FinishedAt != nil {
					at = *b.FinishedAt
				}
				age := now.Sub(at)
				if age < r.OlderThan.Std() {
					continue
				}
				if b.FinishedAt != nil {
					why = append(why, "finished "+days(age)+" ago")
				} else {
					why = append(why, "recorded "+days(age)+" ago")
				}
			}
			if r.KeepLatest > 0 {
				if rank[b] < r.KeepLatest {
					continue
				}
				why = append(why, fmt.Sprintf("older than the %d newest builds of %s", r.KeepLatest, b.Name))
			}
			if reason := excluded(r.Exclude, b); reason != "" {
				plan.Excluded[reason]++
				continue
			}
			plan.Delete = append(plan.Delete, RetentionCandidate{Name: b.Name, Number: b.Number, Rule: sum.Rule,
				Reason: strings.Join(why, "; "), DeleteArtifacts: r.DeleteArtifacts, Build: b})
			sum.Builds++
		}
		plan.Rules = append(plan.Rules, sum)
	}
	slices.SortFunc(plan.Delete, func(a, b RetentionCandidate) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), cmp.Compare(a.Build.ID, b.Build.ID))
	})
	plan.Builds = len(plan.Delete)
	return plan
}

// excluded returns why an exclusion keeps b, or "".
func excluded(e *repo.BuildRetentionExclude, b *Build) string {
	if !b.Closed && (e == nil || e.Open == nil || *e.Open) {
		return ExcludeOpen
	}
	if e == nil {
		return ""
	}
	for _, s := range b.Statuses {
		if slices.Contains(e.PromotionStatus, s) {
			return ExcludePromotion
		}
	}
	for k, v := range e.Properties {
		if got, ok := b.Properties[k]; ok && got == v {
			return ExcludeProperty
		}
	}
	return ""
}

func days(d time.Duration) string {
	if d < 48*time.Hour {
		return d.Truncate(time.Minute).String()
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}
