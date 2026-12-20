// SPDX-License-Identifier: Apache-2.0

package repo

import (
	"fmt"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/pathmatch"
)

// Build retention rule actions.
const (
	BuildRetentionDelete = "delete"
	BuildRetentionKeep   = "keep"
)

// BuildRetention is the global build retention setting (ADR 0022): ordered rules on build names, the first matching
// rule deciding for a build, run on a schedule like a repository's cleanup policy. A build no rule matches is kept.
type BuildRetention struct {
	// Schedule is when runs start; the default is daily at 02:00 UTC.
	Schedule *CleanupSchedule     `json:"schedule,omitempty"`
	Rules    []BuildRetentionRule `json:"rules"`
}

// BuildRetentionRule keeps the builds whose names match, or deletes those that meet every criterion it sets.
type BuildRetentionRule struct {
	Name string `json:"name,omitempty"`
	// Builds are build-name patterns, matched like a permission target's (internal/pathmatch).
	Builds []string `json:"builds"`
	// Action is delete (the default) or keep.
	Action string `json:"action,omitempty"`
	// OlderThan matches builds closed (recorded, if open) longer ago than this, by the server's clock.
	OlderThan Period `json:"olderThan,omitempty"`
	// KeepLatest never matches the N most recently recorded builds of each name.
	KeepLatest int                    `json:"keepLatest,omitempty"`
	Exclude    *BuildRetentionExclude `json:"exclude,omitempty"`
	// DeleteArtifacts also deletes, into the trash, the artifacts a deleted build produced that nothing else
	// protects. Otherwise each repository's own cleanup policy decides about them later.
	DeleteArtifacts bool `json:"deleteArtifacts,omitempty"`
}

// BuildRetentionExclude keeps builds a delete rule selected.
type BuildRetentionExclude struct {
	// PromotionStatus keeps a build whose latest promotion to any target has one of these statuses.
	PromotionStatus []string `json:"promotionStatus,omitempty"`
	// Properties keeps a build that carries one of these properties with the given value.
	Properties map[string]string `json:"properties,omitempty"`
	// Open keeps open builds; unset means true.
	Open *bool `json:"open,omitempty"`
}

// Label names the rule in previews, run history and the audit log.
func (r *BuildRetentionRule) Label(index int) string {
	if r.Name != "" {
		return r.Name
	}
	return "rule " + strconv.Itoa(index+1)
}

// Validate checks the setting.
func (p *BuildRetention) Validate() error {
	if err := p.Schedule.Validate("buildRetention.schedule"); err != nil {
		return err
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		where := fmt.Sprintf("buildRetention.rules[%d]", i)
		if len(r.Builds) == 0 {
			return invalid("%s: builds must list at least one build name or pattern", where)
		}
		for _, b := range r.Builds {
			if b == "" {
				return invalid("%s: a build pattern must not be empty", where)
			}
			if err := pathmatch.Validate(b); err != nil {
				return invalid("%s: %v", where, err)
			}
		}
		if len(r.Name) > 128 {
			return invalid("%s: name is longer than 128 characters", where)
		}
		if r.OlderThan < 0 || r.KeepLatest < 0 {
			return invalid("%s: criteria must not be negative", where)
		}
		switch r.Action {
		case BuildRetentionKeep:
			if r.OlderThan != 0 || r.KeepLatest != 0 || r.Exclude != nil || r.DeleteArtifacts {
				return invalid("%s: a keep rule takes no criteria, exclusions or deleteArtifacts", where)
			}
		case "", BuildRetentionDelete:
			// A rule without criteria would delete every build of a name.
			if r.OlderThan == 0 && r.KeepLatest == 0 {
				return invalid("%s: a delete rule needs olderThan or keepLatest", where)
			}
		default:
			return invalid("%s: action must be delete or keep", where)
		}
		if e := r.Exclude; e != nil {
			for _, s := range e.PromotionStatus {
				if s == "" || len(s) > 128 {
					return invalid("%s: invalid promotion status %q", where, s)
				}
			}
			for k := range e.Properties {
				if k == "" {
					return invalid("%s: a property name must not be empty", where)
				}
			}
		}
	}
	return nil
}
