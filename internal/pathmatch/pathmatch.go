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
	return match(pattern, path)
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

// Validate checks that every "**" in pattern is a whole segment: "a/**/b" and "**" are fine, but "**.jar" and
// "releases/**-final.zip" match nothing, so a rule written that way would silently never apply.
func Validate(pattern string) error {
	for _, seg := range strings.Split(pattern, "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return fmt.Errorf("pattern %q: ** must be a whole path segment (write \"**/*.jar\", not \"**.jar\")", pattern)
		}
	}
	return nil
}

func match(p, s string) bool {
	for len(p) > 0 {
		switch {
		case strings.HasPrefix(p, "**"):
			rest := strings.TrimPrefix(p[2:], "/")
			// "a/**" also matches "a": the "/**" may match nothing.
			if rest == "" {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if (i == 0 || s[i-1] == '/') && match(rest, s[i:]) {
					return true
				}
			}
			return false
		case p[0] == '*':
			rest := p[1:]
			for i := 0; i <= len(s); i++ {
				if match(rest, s[i:]) {
					return true
				}
				if i < len(s) && s[i] == '/' {
					return false
				}
			}
			return false
		case p[0] == '?':
			if len(s) == 0 || s[0] == '/' {
				return false
			}
			p, s = p[1:], s[1:]
		default:
			// "x/**" must match "x" too.
			if p == "/**" && len(s) == 0 {
				return true
			}
			if len(s) == 0 || p[0] != s[0] {
				return false
			}
			p, s = p[1:], s[1:]
		}
	}
	return len(s) == 0
}
