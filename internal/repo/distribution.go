// SPDX-License-Identifier: Apache-2.0

package repo

import (
	"fmt"
	"regexp"
	"strings"
)

// Distro is the distribution release an apt, apk or rpm repository holds packages of, from its distribution
// setting ("debian:12"). The vulnerability gate needs it to find the advisories of OS packages: OSV publishes them
// per release.
type Distro struct {
	// ID is debian, ubuntu, alpine, rocky or almalinux.
	ID string
	// Release is the release as configured: 12 or bookworm (debian), 22.04 (ubuntu), v3.18 or 3.18 (alpine), 9
	// (rocky, almalinux).
	Release string
}

// distroFamilies are the distributions the vulnerability gate has advisories for: the format that holds their
// packages, and the releases it accepts.
var distroFamilies = map[string]struct {
	format  string
	release *regexp.Regexp
}{
	"debian":    {"apt", regexp.MustCompile(`^(\d{1,2}|buster|bullseye|bookworm|trixie|forky)$`)},
	"ubuntu":    {"apt", regexp.MustCompile(`^\d{2}\.\d{2}$`)},
	"alpine":    {"apk", regexp.MustCompile(`^v?\d+\.\d+$`)},
	"rocky":     {"rpm", regexp.MustCompile(`^\d{1,2}$`)},
	"almalinux": {"rpm", regexp.MustCompile(`^\d{1,2}$`)},
}

// distroFormats lists the distributions each format can hold, for error messages.
var distroFormats = map[string]string{
	"apt": "debian:<release> (12 or bookworm) or ubuntu:<release> (22.04)",
	"apk": "alpine:<release> (v3.18)",
	"rpm": "rocky:<major> (9) or almalinux:<major> (9)",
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
	want, ok := distroFormats[format]
	if !ok {
		return Distro{}, "distribution applies to apt, apk and rpm repositories only"
	}
	id, rel, _ := strings.Cut(s, ":")
	f, ok := distroFamilies[id]
	if !ok || f.format != format || !f.release.MatchString(rel) {
		return Distro{}, fmt.Sprintf("distribution %q must be %s", s, want)
	}
	return Distro{ID: id, Release: rel}, ""
}

// Namespace is the package URL namespace of the distribution's packages.
func (d Distro) Namespace() string {
	if d.ID == "rocky" {
		return "rocky-linux" // as Rocky Linux's own advisories spell it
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
