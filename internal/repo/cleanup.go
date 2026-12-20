// SPDX-License-Identifier: Apache-2.0

package repo

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/pathmatch"
)

// Cleanup rule actions.
const (
	CleanupDelete = "cleanup"
	CleanupKeep   = "keep"
)

// Cleanup defaults.
const (
	DefaultCleanupAt      = "02:00"
	DefaultTrashRetention = Period(14 * 24 * time.Hour)
)

// CleanupPolicy is a repository's time-based self-cleanup (requirements §3.1): ordered path rules, each either
// cleaning up or keeping forever, a default for paths no rule matches, a schedule and an optional trash.
type CleanupPolicy struct {
	// Enabled runs the policy on its schedule. A disabled policy can still be previewed and run by hand.
	Enabled bool `json:"enabled"`
	// Schedule is when scheduled runs start; the default is daily at 02:00 UTC.
	Schedule *CleanupSchedule `json:"schedule,omitempty"`
	// Rules are tried in order; the first whose paths match an artifact decides for it.
	Rules []CleanupRule `json:"rules,omitempty"`
	// Default applies to artifacts no rule matches; its paths are ignored. Unset means keep.
	Default *CleanupRule `json:"default,omitempty"`
	// Trash keeps deleted artifacts restorable for a while. Unset means on for 14 days in local repositories and
	// off in remote ones, whose content can be fetched again.
	Trash *TrashConfig `json:"trash,omitempty"`
}

// CleanupSchedule is a daily time with an optional shorter or longer period.
type CleanupSchedule struct {
	// At is the UTC time of day, "HH:MM", that runs are aligned to.
	At string `json:"at,omitempty"`
	// Every is the period between runs, default 1d. Runs happen at At plus whole multiples of Every.
	Every Period `json:"every,omitempty"`
}

// TrashConfig configures soft delete.
type TrashConfig struct {
	Enabled bool `json:"enabled"`
	// Retention is how long deleted artifacts can be restored, default 14d.
	Retention Period `json:"retention,omitempty"`
}

// CleanupRule matches paths and either keeps them forever or cleans up the artifacts that meet every criterion
// it sets.
type CleanupRule struct {
	Name string `json:"name,omitempty"`
	// Paths are patterns (see internal/pathmatch), e.g. "snapshots/**".
	Paths []string `json:"paths,omitempty"`
	// Action is cleanup or keep.
	Action string `json:"action"`
	// OlderThan matches artifacts uploaded (or last overwritten) longer ago than this.
	OlderThan Period `json:"olderThan,omitempty"`
	// NotDownloadedFor matches artifacts not downloaded for this long (counted from the upload if never).
	NotDownloadedFor Period `json:"notDownloadedFor,omitempty"`
	// KeepLatest keeps the newest N versions of each package among the artifacts the rule matches (with
	// PrereleaseOnly, among the pre-releases) and matches the older ones.
	KeepLatest int `json:"keepLatest,omitempty"`
	// MaxSize deletes the least recently used matching artifacts until everything the rule matches fits.
	MaxSize ByteSize `json:"maxSize,omitempty"`
	// PrereleaseOnly matches only pre-release and SNAPSHOT versions.
	PrereleaseOnly bool `json:"prereleaseOnly,omitempty"`
	// AllowDeleteLatest lets the rule delete the newest version of a package, which is otherwise protected.
	AllowDeleteLatest bool `json:"allowDeleteLatest,omitempty"`
}

// Label names the rule for previews and the audit log.
func (r *CleanupRule) Label(index int) string {
	if r.Name != "" {
		return r.Name
	}
	if index < 0 {
		return "default"
	}
	return "rule " + strconv.Itoa(index+1)
}

// Matches reports whether the rule's paths match path.
func (r *CleanupRule) Matches(path string) bool { return pathmatch.Any(r.Paths, path) }

// HasCriteria reports whether a cleanup rule sets anything to select artifacts by.
func (r *CleanupRule) HasCriteria() bool {
	return r.OlderThan > 0 || r.NotDownloadedFor > 0 || r.KeepLatest > 0 || r.MaxSize > 0 || r.PrereleaseOnly
}

func (r *CleanupRule) validate(where string, needPaths bool) error {
	switch r.Action {
	case CleanupKeep:
		if r.HasCriteria() || r.AllowDeleteLatest {
			return invalid("%s: a keep rule takes no criteria", where)
		}
	case CleanupDelete:
		if !r.HasCriteria() {
			return invalid("%s: a cleanup rule needs at least one criterion (olderThan, notDownloadedFor, keepLatest, maxSize, prereleaseOnly)", where)
		}
	default:
		return invalid("%s: action must be cleanup or keep", where)
	}
	if needPaths && len(r.Paths) == 0 {
		return invalid("%s: paths must list at least one pattern", where)
	}
	for _, p := range r.Paths {
		if p == "" || strings.HasPrefix(p, "/") {
			return invalid("%s: path pattern %q must be non-empty and relative", where, p)
		}
		if err := pathmatch.Validate(p); err != nil {
			return invalid("%s: %v", where, err)
		}
	}
	if r.OlderThan < 0 || r.NotDownloadedFor < 0 || r.KeepLatest < 0 || r.MaxSize < 0 {
		return invalid("%s: criteria must not be negative", where)
	}
	return nil
}

// Validate checks the policy.
func (p *CleanupPolicy) Validate() error {
	for i := range p.Rules {
		if err := p.Rules[i].validate(fmt.Sprintf("cleanup.rules[%d]", i), true); err != nil {
			return err
		}
	}
	if p.Default != nil {
		if len(p.Default.Paths) > 0 {
			return invalid("cleanup.default applies to every path no rule matches; it takes no paths")
		}
		if err := p.Default.validate("cleanup.default", false); err != nil {
			return err
		}
	}
	if err := p.Schedule.Validate("cleanup.schedule"); err != nil {
		return err
	}
	if t := p.Trash; t != nil && t.Retention < 0 {
		return invalid("cleanup.trash.retention must not be negative")
	}
	return nil
}

// TrashFor returns whether deletes go to the trash in a repository of kind k, and for how long.
func (p *CleanupPolicy) TrashFor(k Kind) (bool, time.Duration) {
	if p == nil || p.Trash == nil {
		if k == Remote {
			return false, 0
		}
		return true, DefaultTrashRetention.Std()
	}
	ret := p.Trash.Retention
	if ret == 0 {
		ret = DefaultTrashRetention
	}
	return p.Trash.Enabled, ret.Std()
}

// Validate checks the schedule; where names it in errors. A nil schedule is valid (the default).
func (s *CleanupSchedule) Validate(where string) error {
	if s == nil {
		return nil
	}
	if s.At != "" {
		if _, err := parseClock(s.At); err != nil {
			return invalid("%s.at %q must be HH:MM", where, s.At)
		}
	}
	if s.Every != 0 && s.Every < Period(time.Hour) {
		return invalid("%s.every must be at least 1h", where)
	}
	return nil
}

// values returns the schedule's clock time and period with the defaults applied.
func (s *CleanupSchedule) values() (at string, every time.Duration) {
	at, every = DefaultCleanupAt, 24*time.Hour
	if s != nil {
		if s.At != "" {
			at = s.At
		}
		if s.Every != 0 {
			every = s.Every.Std()
		}
	}
	return at, every
}

// Spec is a stable text form of the schedule, to notice when it changes.
func (s *CleanupSchedule) Spec() string {
	at, every := s.values()
	return at + "/" + Period(every).String()
}

// Period is the time between runs.
func (s *CleanupSchedule) Period() time.Duration {
	_, every := s.values()
	return every
}

// Next returns the first run time after now: At (UTC) plus a whole multiple of Every, counted from 1970-01-01.
func (s *CleanupSchedule) Next(now time.Time) time.Time {
	at, every := s.values()
	offset, _ := parseClock(at)
	base := time.Unix(0, 0).UTC().Add(offset)
	k := now.Sub(base)/every + 1
	if now.Before(base) {
		k = 0
	}
	return base.Add(k * every)
}

func parseClock(s string) (time.Duration, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, err
	}
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute, nil
}

// Clone returns a deep copy.
func (p *CleanupPolicy) Clone() *CleanupPolicy {
	c := *p
	if p.Schedule != nil {
		s := *p.Schedule
		c.Schedule = &s
	}
	if p.Trash != nil {
		t := *p.Trash
		c.Trash = &t
	}
	if p.Default != nil {
		d := p.Default.clone()
		c.Default = &d
	}
	c.Rules = make([]CleanupRule, len(p.Rules))
	for i := range p.Rules {
		c.Rules[i] = p.Rules[i].clone()
	}
	if p.Rules == nil {
		c.Rules = nil
	}
	return &c
}

func (r CleanupRule) clone() CleanupRule {
	r.Paths = append([]string(nil), r.Paths...)
	return r
}

// Period is a duration written as Go syntax or whole days: "12h", "30d".
type Period time.Duration

// ParsePeriod parses "30d" or a Go duration.
func ParsePeriod(s string) (Period, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 || days > 100*365 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return Period(time.Duration(days) * 24 * time.Hour), nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: use Go syntax (12h) or days (30d)", s)
	}
	return Period(v), nil
}

// Std returns the value as a time.Duration.
func (p Period) Std() time.Duration { return time.Duration(p) }

// String writes whole days as "30d" and anything else in Go syntax.
func (p Period) String() string {
	d := time.Duration(p)
	if d > 0 && d%(24*time.Hour) == 0 {
		return strconv.FormatInt(int64(d/(24*time.Hour)), 10) + "d"
	}
	return d.String()
}

// MarshalJSON implements json.Marshaler.
func (p Period) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

// UnmarshalJSON implements json.Unmarshaler.
func (p *Period) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"30d\" or \"12h\": %w", err)
	}
	v, err := ParsePeriod(s)
	if err != nil {
		return err
	}
	*p = v
	return nil
}

// ByteSize is a size in bytes, written as a number or with a unit: "500MB", "10GiB".
type ByteSize int64

var byteUnits = []struct {
	suffix string
	n      int64
}{
	{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
	{"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"TB", 1e12}, {"B", 1},
}

// ParseByteSize parses "10GiB", "500MB" or a plain number of bytes.
func ParseByteSize(s string) (ByteSize, error) {
	s = strings.TrimSpace(s)
	mult := int64(1)
	for _, u := range byteUnits {
		if n, ok := strings.CutSuffix(s, u.suffix); ok {
			s, mult = strings.TrimSpace(n), u.n
			break
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || v*float64(mult) > 1<<62 {
		return 0, fmt.Errorf("invalid size %q: use bytes or a unit such as 500MB or 10GiB", s)
	}
	return ByteSize(v * float64(mult)), nil
}

// String writes the size with the largest binary unit that divides it.
func (b ByteSize) String() string {
	for _, u := range []struct {
		suffix string
		n      int64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}} {
		if b > 0 && int64(b)%u.n == 0 {
			return strconv.FormatInt(int64(b)/u.n, 10) + u.suffix
		}
	}
	return strconv.FormatInt(int64(b), 10)
}

// UnmarshalText implements encoding.TextUnmarshaler, for sizes in YAML configuration.
func (b *ByteSize) UnmarshalText(text []byte) error {
	v, err := ParseByteSize(string(text))
	if err != nil {
		return err
	}
	*b = v
	return nil
}

// MarshalJSON implements json.Marshaler.
func (b ByteSize) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// UnmarshalJSON implements json.Unmarshaler; it accepts a number or a string.
func (b *ByteSize) UnmarshalJSON(data []byte) error {
	var n int64
	if err := json.Unmarshal(data, &n); err == nil {
		*b = ByteSize(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("size must be a number of bytes or a string like \"10GiB\"")
	}
	v, err := ParseByteSize(s)
	if err != nil {
		return err
	}
	*b = v
	return nil
}
