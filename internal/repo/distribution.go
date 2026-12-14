// SPDX-License-Identifier: Apache-2.0

package repo

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Distro is the distribution release an apt, apk or rpm repository holds packages of, from its distribution
// setting ("debian:12"). The vulnerability gate needs it to find the advisories of OS packages: OSV publishes them
// per release.
type Distro struct {
	// ID is the distribution family's ID (DistroFamily.ID): debian, ubuntu, alpine, rocky or almalinux.
	ID string
	// Release is the release as configured: 12 or bookworm (debian), 22.04 (ubuntu), v3.18 or 3.18 (alpine), 9
	// (rocky, almalinux).
	Release string
}

// DistroFamily is a distribution the vulnerability gate has advisories for, whose packages a format holds.
type DistroFamily struct {
	// ID is the distribution as the setting names it, before the colon: "debian" in "debian:12".
	ID string
	// Release matches the releases the setting accepts after the colon.
	Release *regexp.Regexp
	// Namespace is the package URL namespace of its packages, if not ID: as the distribution's own advisories
	// spell it.
	Namespace string
}

// Distributions is a format's distribution setting: the distributions its repositories may hold packages of.
type Distributions struct {
	// Usage says what the setting must be, in error messages: "alpine:<release> (v3.18)".
	Usage string
	// Example is an example setting, for the portal: "alpine:v3.18"; its first word is the placeholder.
	Example string
	// Note, if set, is said after what the setting is for, in the portal.
	Note     string
	Families []DistroFamily
}

var (
	distroMu sync.RWMutex
	// distroFamilies are the registered distributions by ID, and distroFormats the format holding each.
	distroFamilies = map[string]DistroFamily{}
	distroFormats  = map[string]string{}
	// formatDistros are the formats' distribution settings.
	formatDistros = map[string]Distributions{}
)

// RegisterDistributions records the distributions a format's repositories may hold packages of, which gives them
// the distribution setting. Formats call it at init time. It panics on a format or distribution registered twice,
// which are programming errors.
func RegisterDistributions(format string, d Distributions) {
	distroMu.Lock()
	defer distroMu.Unlock()
	if format == "" || d.Usage == "" || len(d.Families) == 0 {
		panic("distributions registered without a format, usage or family: " + format)
	}
	if _, dup := formatDistros[format]; dup {
		panic("distributions registered twice: " + format)
	}
	for _, f := range d.Families {
		if f.ID == "" || f.Release == nil {
			panic("distribution registered without an ID or release pattern: " + format)
		}
		if _, dup := distroFamilies[f.ID]; dup {
			panic("distribution registered twice: " + f.ID)
		}
	}
	d.Families = slices.Clone(d.Families)
	for _, f := range d.Families {
		distroFamilies[f.ID], distroFormats[f.ID] = f, format
	}
	formatDistros[format] = d
}

// FormatDistributions returns the distribution setting a format registered (RegisterDistributions).
func FormatDistributions(format string) (Distributions, bool) {
	distroMu.RLock()
	defer distroMu.RUnlock()
	d, ok := formatDistros[format]
	return d, ok
}

// distroFormatsText names the formats with a distribution setting, for messages.
func distroFormatsText() string {
	distroMu.RLock()
	defer distroMu.RUnlock()
	fs := make([]string, 0, len(formatDistros))
	for f := range formatDistros {
		fs = append(fs, f)
	}
	slices.Sort(fs)
	return formatList(fs)
}

// ParseDistribution parses a repository's distribution setting for a format: "<id>:<release>".
func ParseDistribution(format, s string) (Distro, error) {
	d, msg := parseDistribution(format, s)
	if msg != "" {
		return Distro{}, invalid("%s", msg)
	}
	return d, nil
}

// parseDistribution parses a distribution setting, which may be empty; msg says what is wrong with it.
func parseDistribution(format, s string) (d Distro, msg string) {
	if s == "" {
		return Distro{}, ""
	}
	want, ok := FormatDistributions(format)
	if !ok {
		return Distro{}, "distribution applies to " + distroFormatsText() + " repositories only"
	}
	id, rel, _ := strings.Cut(s, ":")
	distroMu.RLock()
	f, ok := distroFamilies[id]
	holder := distroFormats[id]
	distroMu.RUnlock()
	if !ok || holder != format || !f.Release.MatchString(rel) {
		return Distro{}, fmt.Sprintf("distribution %q must be %s", s, want.Usage)
	}
	return Distro{ID: id, Release: rel}, ""
}

// Namespace is the package URL namespace of the distribution's packages.
func (d Distro) Namespace() string {
	distroMu.RLock()
	f := distroFamilies[d.ID]
	distroMu.RUnlock()
	if f.Namespace != "" {
		return f.Namespace
	}
	return d.ID
}

// Qualifier is the package URL distro qualifier of the distribution's packages: debian-12, ubuntu-22.04,
// alpine-3.18, rocky-linux-9, almalinux-9.
func (d Distro) Qualifier() string {
	if d.ID == "" {
		return ""
	}
	return d.Namespace() + "-" + strings.TrimPrefix(d.Release, "v")
}

// Distribution returns the distribution a local or remote repository holds packages of, if it is set.
func (r *Repository) Distribution() (Distro, bool) {
	var s string
	switch {
	case r.Local != nil:
		s = r.Local.Distribution
	case r.Remote != nil:
		s = r.Remote.Distribution
	}
	if s == "" {
		return Distro{}, false
	}
	d, err := ParseDistribution(r.Format, s)
	return d, err == nil
}
