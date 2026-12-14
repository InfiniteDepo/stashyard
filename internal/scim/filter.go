// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"fmt"
	"strings"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// schema URNs whose attributes a filter or path may name with the URN in front.
var schemaPrefixes = []string{schemaUser + ":", schemaGroup + ":"}

// attrName returns a SCIM attribute name as Stashyard compares it: lowercased (attribute names are
// case-insensitive, RFC 7643 §2.1), without a core schema URN in front.
func attrName(a string) string {
	a = strings.TrimSpace(a)
	for _, p := range schemaPrefixes {
		if len(a) > len(p) && strings.EqualFold(a[:len(p)], p) {
			a = a[len(p):]
			break
		}
	}
	return strings.ToLower(a)
}

// Limits of a filter: identity providers send one or two comparisons. Longer filters only cost queries.
const (
	maxFilterBytes = 1024
	maxFilterConds = 10
)

// parseFilter parses the filters Stashyard supports: one or more `attribute eq "value"` comparisons joined with
// `and` (RFC 7644 §3.4.2.2), which is what identity providers send to find a resource before creating it. allowed
// lists the attributes (lowercased) that may be compared. Anything else, or a filter longer than maxFilterBytes or
// with more than maxFilterConds comparisons, is an invalidFilter error.
func parseFilter(f string, allowed ...string) ([]iam.SCIMCond, error) {
	bad := func(format string, args ...any) error {
		return &iam.SCIMError{Status: 400, Type: "invalidFilter", Detail: fmt.Sprintf(format, args...)}
	}
	if len(f) > maxFilterBytes {
		return nil, bad("the filter is longer than %d bytes", maxFilterBytes)
	}
	var conds []iam.SCIMCond
	rest := strings.TrimSpace(f)
	for {
		attr, after, ok := cutSpace(rest)
		if !ok {
			return nil, bad("filter %q: want attribute eq \"value\"", f)
		}
		op, after, ok := cutSpace(after)
		if !ok || !strings.EqualFold(op, "eq") {
			return nil, bad("filter %q: only the eq operator is supported", f)
		}
		value, after, err := quoted(after)
		if err != nil {
			return nil, bad("filter %q: %v", f, err)
		}
		a := attrName(attr)
		found := false
		for _, x := range allowed {
			found = found || x == a
		}
		if !found {
			return nil, bad("filtering on %q is not supported; use %s", attr, strings.Join(allowed, ", "))
		}
		if len(conds) == maxFilterConds {
			return nil, bad("the filter has more than %d comparisons", maxFilterConds)
		}
		conds = append(conds, iam.SCIMCond{Attr: a, Value: value})
		rest = strings.TrimSpace(after)
		if rest == "" {
			return conds, nil
		}
		join, after, ok := cutSpace(rest)
		if !ok || !strings.EqualFold(join, "and") {
			return nil, bad("filter %q: comparisons can only be joined with and", f)
		}
		rest = strings.TrimSpace(after)
	}
}

// cutSpace splits s at its first run of spaces.
func cutSpace(s string) (string, string, bool) {
	s = strings.TrimLeft(s, " ")
	i := strings.IndexByte(s, ' ')
	if i <= 0 {
		return "", "", false
	}
	return s[:i], strings.TrimLeft(s[i:], " "), true
}

// quoted reads a JSON-style quoted string at the start of s and returns it and what follows.
func quoted(s string) (string, string, error) {
	if !strings.HasPrefix(s, `"`) {
		return "", "", fmt.Errorf("the value must be a quoted string")
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			if i+1 == len(s) {
				return "", "", fmt.Errorf("unterminated string")
			}
			i++
			switch e := s[i]; e {
			case '"', '\\', '/':
				b.WriteByte(e)
			default:
				return "", "", fmt.Errorf("unsupported escape \\%c", e)
			}
		case '"':
			return b.String(), s[i+1:], nil
		default:
			b.WriteByte(c)
		}
	}
	return "", "", fmt.Errorf("unterminated string")
}
