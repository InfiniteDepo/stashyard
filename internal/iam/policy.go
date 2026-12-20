// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"slices"

	"github.com/infinitedepo/stashyard/internal/pathmatch"
)

// Policy is a snapshot of every permission target, cached per node and dropped on any change in the cluster.
type Policy struct {
	targets []*Target
}

// policyLoaded is a test hook.
var policyLoaded func()

// Policy returns the current permission snapshot.
func (s *Store) Policy(ctx context.Context) (*Policy, error) {
	if p, ok := s.policy.Get(""); ok {
		return p, nil
	}
	s.policyMu.Lock()
	gen := s.policyGen
	s.policyMu.Unlock()
	targets, err := s.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	p := &Policy{targets: targets}
	if policyLoaded != nil {
		policyLoaded()
	}
	s.policyMu.Lock()
	if s.policyGen == gen {
		s.policy.Set("", p)
	}
	s.policyMu.Unlock()
	return p, nil
}

// Subject is who is asking: a user and their groups.
type Subject struct {
	UserID   int64
	GroupIDs []int64
}

// MatchRepo reports whether a repository name matches any of the patterns.
func MatchRepo(patterns []string, repo string) bool { return pathmatch.Any(patterns, repo) }

// applies reports whether target t covers repo and path. An empty path asks about the repository as a whole, which
// a path-limited target covers partially; per-path checks then decide.
func (t *Target) applies(repo, path string) bool {
	if !MatchRepo(t.Repositories, repo) {
		return false
	}
	return path == "" || len(t.Paths) == 0 || pathmatch.Any(t.Paths, path)
}

// Allowed reports whether the subject may perform action on path in repo.
func (p *Policy) Allowed(sub Subject, repo, path string, action Action) bool {
	for _, t := range p.targets {
		if !t.applies(repo, path) {
			continue
		}
		for _, g := range t.Grants {
			if g.matches(sub) && implies(g.Actions, action) {
				return true
			}
		}
	}
	return false
}

// AllowedEverywhere reports whether the subject may perform action on every path in repo: some target that applies
// to the repository without path patterns grants it. Listings use it to skip per-path checks.
func (p *Policy) AllowedEverywhere(sub Subject, repo string, action Action) bool {
	for _, t := range p.targets {
		if !MatchRepo(t.Repositories, repo) || len(t.Paths) > 0 {
			continue
		}
		for _, g := range t.Grants {
			if g.matches(sub) && implies(g.Actions, action) {
				return true
			}
		}
	}
	return false
}

// BuildAllowed reports whether the subject may perform action on builds named name (ADR 0022).
func (p *Policy) BuildAllowed(sub Subject, name string, action Action) bool {
	for _, t := range p.targets {
		if !pathmatch.Any(t.Builds, name) {
			continue
		}
		for _, g := range t.Grants {
			if g.matches(sub) && implies(g.Actions, action) {
				return true
			}
		}
	}
	return false
}

func (g Grant) matches(sub Subject) bool {
	if g.Everyone {
		return sub.UserID != 0
	}
	if g.userID != 0 {
		return g.userID == sub.UserID
	}
	_, ok := slices.BinarySearch(sub.GroupIDs, g.groupID)
	return ok
}

// implies reports whether granted actions include want: Manage implies everything, and any action implies Read.
func implies(granted []Action, want Action) bool {
	if slices.Contains(granted, want) || slices.Contains(granted, Manage) {
		return true
	}
	return want == Read && len(granted) > 0
}

// Reason explains one grant that applies to a user.
type Reason struct {
	Target string   `json:"target"`
	Paths  []string `json:"paths,omitempty"`
	// Builds are the build-name patterns of the target, in ExplainBuilds.
	Builds []string `json:"builds,omitempty"`
	// Via is "user" for a direct grant, "everyone", or the group name.
	Via     string   `json:"via"`
	Actions []Action `json:"actions"`
}

// ExplainBuilds lists the grants on build names that apply to the subject. groupNames maps the subject's group ids
// to names.
func (p *Policy) ExplainBuilds(sub Subject, groupNames map[int64]string) []Reason {
	out := []Reason{}
	for _, t := range p.targets {
		if len(t.Builds) == 0 {
			continue
		}
		for _, g := range t.Grants {
			if g.matches(sub) {
				out = append(out, Reason{Target: t.Name, Builds: t.Builds, Via: g.via(groupNames), Actions: g.Actions})
			}
		}
	}
	return out
}

func (g Grant) via(groupNames map[int64]string) string {
	switch {
	case g.Everyone:
		return "everyone"
	case g.groupID != 0:
		return "group:" + groupNames[g.groupID]
	}
	return "user"
}

// Explain lists the grants that apply to the subject on repo, for the "what can this user do" view.
// groupNames maps the subject's group ids to names.
func (p *Policy) Explain(sub Subject, groupNames map[int64]string, repo string) []Reason {
	var out []Reason
	for _, t := range p.targets {
		if !t.applies(repo, "") {
			continue
		}
		for _, g := range t.Grants {
			if !g.matches(sub) {
				continue
			}
			out = append(out, Reason{Target: t.Name, Paths: t.Paths, Via: g.via(groupNames), Actions: g.Actions})
		}
	}
	return out
}
