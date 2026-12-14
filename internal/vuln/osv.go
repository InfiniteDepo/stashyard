// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"

	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss40 "github.com/pandatix/go-cvss/40"
)

// Severity levels, from most to least severe.
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
	Unknown  = "unknown"
)

// Severities lists every level, most severe first.
var Severities = []string{Critical, High, Medium, Low, Unknown}

// severityRank orders levels: higher is more severe.
func severityRank(s string) int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// osvRecord is the subset of the OSV schema (https://ossf.github.io/osv-schema/) the gate uses.
type osvRecord struct {
	ID               string          `json:"id"`
	Modified         time.Time       `json:"modified"`
	Published        *time.Time      `json:"published"`
	Withdrawn        *time.Time      `json:"withdrawn"`
	Aliases          []string        `json:"aliases"`
	Upstream         []string        `json:"upstream"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Severity         []osvSeverity   `json:"severity"`
	Affected         []osvAffected   `json:"affected"`
	References       []osvReference  `json:"references"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Severity          []osvSeverity   `json:"severity"`
	Ranges            []Range         `json:"ranges"`
	Versions          []string        `json:"versions"`
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
	DatabaseSpecific  json.RawMessage `json:"database_specific"`
}

// Range is an OSV affected range: events in version order.
type Range struct {
	Type   string       `json:"type"`
	Events []RangeEvent `json:"events"`
}

// RangeEvent is one OSV range event; exactly one field is set.
type RangeEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

func (e RangeEvent) version() string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	case e.LastAffected != "":
		return e.LastAffected
	}
	return e.Limit
}

// Affected is one stored package entry of an advisory.
type Affected struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Ranges    []Range  `json:"ranges"`
	Versions  []string `json:"versions"`
	// Severity overrides the advisory's severity for this package (some databases rate per package).
	Severity string `json:"severity,omitempty"`
	// SeveritySource names who rated Severity, when the entry says: a Trivy DB source such as "redhat" or "nvd".
	SeveritySource string `json:"severitySource,omitempty"`
	// VendorSeverity is true when Severity is the distribution vendor's own rating, which the gate prefers to
	// other ratings of the same vulnerability (docs/vulnerabilities.md#severity).
	VendorSeverity bool `json:"vendorSeverity,omitempty"`
	// Attribution names the entry's publisher, for Trivy DB entries (whose publisher differs per distribution).
	Attribution *Attribution `json:"attribution,omitempty"`
	// Arches, if set, are the architectures the entry applies to (a Trivy DB entry of Rocky Linux or AlmaLinux):
	// a package whose package URL names another arch skips it; one that names none is checked against all.
	Arches []string `json:"arches,omitempty"`
}

// Match reports whether version is affected and, if so, the fixed versions above it (lowest first).
func (a *Affected) Match(version string) (affected bool, fixed []string) {
	cmp := comparerFor(a.Ecosystem)
	if slices.Contains(a.Versions, version) {
		affected = true
	}
	for _, r := range a.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue // GIT ranges name commits, not versions
		}
		c := cmp
		if e, ok := LookupEcosystem(a.Ecosystem); r.Type == "SEMVER" && (!ok || !e.OwnSemverRanges) {
			c = SemVer // plain SemVer 2.0
		}
		if _, ok := c(version, version); !ok {
			// A version the ecosystem's parser rejects cannot be placed in the range: report it affected (with no
			// fix to suggest) rather than let an unusual spelling slip past the gate. A range whose own versions
			// cannot be ordered says nothing either way.
			if orderable(c, r.Events) {
				affected = true
			}
			continue
		}
		in, fx := matchRange(c, r.Events, version)
		if in {
			affected = true
			fixed = append(fixed, fx...)
		} else if affected {
			// Listed explicitly in versions: still report fixes from ranges that cover later versions.
			fixed = append(fixed, fx...)
		}
	}
	if !affected {
		return false, nil
	}
	slices.SortFunc(fixed, func(x, y string) int { c, _ := cmp(x, y); return c })
	return true, slices.Compact(fixed)
}

// orderable reports whether cmp can parse every version a range's events name.
func orderable(cmp Comparer, events []RangeEvent) bool {
	for _, e := range events {
		if v := e.version(); v != "0" && v != "" {
			if _, ok := cmp(v, v); !ok {
				return false
			}
		}
	}
	return len(events) > 0
}

// matchRange evaluates OSV events for version, following the schema's algorithm: events are applied in version
// order; introduced turns the range on, fixed and versions above last_affected turn it off. It also returns the
// fixed versions of this range that are above version.
func matchRange(cmp Comparer, events []RangeEvent, version string) (bool, []string) {
	for _, e := range events {
		if v := e.version(); v != "0" && v != "" {
			if _, ok := cmp(v, v); !ok {
				return false, nil // an event we cannot order makes the whole range unknowable; skip it
			}
		}
	}
	evs := slices.Clone(events)
	slices.SortStableFunc(evs, func(x, y RangeEvent) int {
		xv, yv := x.version(), y.version()
		if xv == yv {
			return 0
		}
		if xv == "0" {
			return -1
		}
		if yv == "0" {
			return 1
		}
		c, _ := cmp(xv, yv)
		return c
	})
	affected := false
	var fixed []string
	for _, e := range evs {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" {
				affected = true
			} else if c, ok := cmp(version, e.Introduced); ok && c >= 0 {
				affected = true
			}
		case e.Fixed != "":
			c, ok := cmp(version, e.Fixed)
			if ok && c >= 0 {
				affected = false
			} else if ok && affected {
				fixed = append(fixed, e.Fixed)
			}
		case e.LastAffected != "":
			if c, ok := cmp(version, e.LastAffected); ok && c > 0 {
				affected = false
			}
		}
	}
	if !affected {
		return false, nil
	}
	return true, fixed[:min(len(fixed), 1)]
}

// recordSeverity rates an advisory: a severity named by the database wins, then the highest CVSS score.
func recordSeverity(sev []osvSeverity, dbSpecific json.RawMessage) (string, float64) {
	if level := namedSeverity(dbSpecific); level != "" {
		_, score := cvssSeverity(sev)
		return level, score
	}
	return cvssSeverity(sev)
}

// namedSeverity reads database_specific.severity (GitHub: LOW, MODERATE, HIGH, CRITICAL) and similar fields.
func namedSeverity(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var ds struct {
		Severity json.RawMessage `json:"severity"`
	}
	if json.Unmarshal(raw, &ds) != nil || len(ds.Severity) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(ds.Severity, &s) != nil {
		return ""
	}
	return levelFromName(s)
}

func levelFromName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return Critical
	case "high", "important":
		return High
	case "moderate", "medium":
		return Medium
	case "low", "negligible", "unimportant":
		return Low
	}
	return ""
}

// cvssSeverity computes the base score of every CVSS vector and rates the highest; an "Ubuntu" priority is used
// when there is no vector.
func cvssSeverity(sev []osvSeverity) (string, float64) {
	best := -1.0
	named := ""
	for _, s := range sev {
		var score float64
		var err error
		switch s.Type {
		case "CVSS_V3":
			if strings.HasPrefix(s.Score, "CVSS:3.0/") {
				var v *cvss30.CVSS30
				if v, err = cvss30.ParseVector(s.Score); err == nil {
					score = v.BaseScore()
				}
			} else {
				var v *cvss31.CVSS31
				if v, err = cvss31.ParseVector(s.Score); err == nil {
					score = v.BaseScore()
				}
			}
		case "CVSS_V4":
			var v *cvss40.CVSS40
			if v, err = cvss40.ParseVector(s.Score); err == nil {
				score = v.Score()
			}
		default:
			if l := levelFromName(s.Score); l != "" && severityRank(l) > severityRank(named) {
				named = l
			}
			continue
		}
		if err == nil && score > best {
			best = score
		}
	}
	if best < 0 {
		if named != "" {
			return named, 0
		}
		return Unknown, 0
	}
	return levelFromScore(best), math.Round(best*10) / 10
}

// levelFromScore applies the CVSS qualitative rating scale.
func levelFromScore(s float64) string {
	switch {
	case s >= 9.0:
		return Critical
	case s >= 7.0:
		return High
	case s >= 4.0:
		return Medium
	case s > 0:
		return Low
	}
	return Unknown
}
