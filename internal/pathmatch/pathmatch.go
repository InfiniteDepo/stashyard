// SPDX-License-Identifier: Apache-2.0

// Package pathmatch matches slash-separated paths against glob patterns, as used by include/exclude rules,
// cleanup rules and permission targets.
//
//   - matches any run of characters except '/'
//     **  matches any run of characters including '/' (as a whole segment, "a/**" also matches "a")
//     ?   matches one character except '/'
//
// Everything else matches itself.
package pathmatch

import (
	"fmt"
	"strings"
)

// Match reports whether path matches pattern.
func Match(pattern, path string) bool {
	ok, _ := match(pattern, path)
	return ok
}

// Any reports whether path matches any of the patterns.
func Any(patterns []string, path string) bool {
	for _, p := range patterns {
		if Match(p, path) {
			return true
		}
	}
	return false
}

// MaxPatternLength and MaxWildcards bound a pattern Validate accepts. Matching is linear in the pattern and the
// path whatever the pattern, so these only keep rules readable and their cost per path small.
const (
	MaxPatternLength = 1024
	MaxWildcards     = 64
)

// Validate checks that every "**" in pattern is a whole segment: "a/**/b" and "**" are fine, but "**.jar" and
// "releases/**-final.zip" match nothing, so a rule written that way would silently never apply. It also bounds the
// pattern's length and its number of wildcards.
func Validate(pattern string) error {
	if len(pattern) > MaxPatternLength {
		return fmt.Errorf("pattern %.32q...: longer than %d bytes", pattern, MaxPatternLength)
	}
	wildcards := 0
	for _, seg := range strings.Split(pattern, "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return fmt.Errorf("pattern %q: ** must be a whole path segment (write \"**/*.jar\", not \"**.jar\")", pattern)
		}
		if seg == "**" {
			wildcards++
			continue
		}
		wildcards += strings.Count(seg, "*") + strings.Count(seg, "?")
	}
	if wildcards > MaxWildcards {
		return fmt.Errorf("pattern %.32q...: more than %d wildcards", pattern, MaxWildcards)
	}
	return nil
}

// match runs the pattern as a set of positions in it, advanced one character of the path at a time, so its cost
// is at most the product of their lengths, whatever the pattern. A position is where the pattern goes on next: at
// a "**" or a "*" it is that wildcard, still taking characters; elsewhere it is the character (or "?") to match.
// It also returns the steps it took (positions advanced or entered), which tests bound.
func match(p, s string) (bool, int) {
	m := &matcher{p: p, cur: make([]bool, len(p)+1), next: make([]bool, len(p)+1)}
	if m.enter(m.cur, 0) {
		return true, m.steps
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		clear(m.next)
		for j, on := range m.cur {
			if !on || j == len(p) {
				continue
			}
			m.steps++
			var all bool
			switch {
			case strings.HasPrefix(p[j:], "**"):
				m.next[j] = true // takes any character, '/' too
				if c == '/' {
					all = m.enter(m.next, m.afterDoubleStar(j)) // the rest may start after any '/'
				}
			case p[j] == '*':
				if c != '/' {
					m.next[j] = true
					all = m.enter(m.next, j+1)
				}
			case p[j] == '?':
				if c != '/' {
					all = m.enter(m.next, j+1)
				}
			case p[j] == c:
				all = m.enter(m.next, j+1)
			}
			if all {
				return true, m.steps
			}
		}
		m.cur, m.next = m.next, m.cur
		if !anyTrue(m.cur) {
			return false, m.steps
		}
	}
	for j, on := range m.cur {
		// At the end of the path the pattern must be done, or have only "/**" left: "x/**" matches "x".
		if on && (j == len(p) || p[j:] == "/**") {
			return true, m.steps
		}
	}
	return false, m.steps
}

type matcher struct {
	p         string
	cur, next []bool
	steps     int
}

// afterDoubleStar is where the pattern goes on after the "**" at j: past it and one '/' after it.
func (m *matcher) afterDoubleStar(j int) int {
	r := j + 2
	if r < len(m.p) && m.p[r] == '/' {
		r++
	}
	return r
}

// enter adds position j to set, with every position reachable from it without taking a character: past a "*",
// which may take none, and past a "**", which may too. It reports a "**" that ends the pattern, which matches
// whatever is left.
func (m *matcher) enter(set []bool, j int) bool {
	for {
		if set[j] {
			return false
		}
		set[j] = true
		m.steps++
		switch {
		case strings.HasPrefix(m.p[j:], "**"):
			r := m.afterDoubleStar(j)
			if r == len(m.p) {
				return true
			}
			j = r
		case j < len(m.p) && m.p[j] == '*':
			j++
		default:
			return false
		}
	}
}

func anyTrue(set []bool) bool {
	for _, on := range set {
		if on {
			return true
		}
	}
	return false
}
