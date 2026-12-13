// SPDX-License-Identifier: Apache-2.0

package live

// This file has no build tag, so the pin logic's unit tests (pins_unit_test.go) run with the ordinary unit tests;
// the live tests that use it need -tags live.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// refreshPins is the command that refreshes the pins, for the messages that ask for it.
const refreshPins = "go test -tags live -count=1 -run TestPins ./test/live -update"

// pinFields are the packages.json fields that pin a package's checksum, one per algorithm a verify compares.
var pinFields = []string{"sha1", "sha256", "sha512", "md5", "h1"}

// expectedSum returns the checksum a package's file must have, and where it comes from. A pinned package's
// releases are immutable, so outside the full set its pin is the expected checksum and the upstream is not asked:
// public upstreams rate-limit the CI runners (Maven Central answers 429). The full (nightly) set still asks the
// upstream, and a checksum that differs from the pin is an error: the release was re-published. A package without
// a pin is always checked against its upstream.
func expectedSum(full bool, pin string, upstream func() string) (sum, source string, err error) {
	switch {
	case pin == "":
		return upstream(), "upstream", nil
	case !full:
		return pin, "pinned", nil
	}
	if got := upstream(); got != pin {
		return pin, "pinned", fmt.Errorf("the upstream now publishes checksum %s, but packages.json pins %s: "+
			"was the release re-published? If the upstream's is right, refresh the pins (%s)", got, pin, refreshPins)
	}
	return pin, "pinned and upstream", nil
}

// checkSum checks got, the algo checksum of the file what, against the expected one (expectedSum).
func checkSum(full bool, algo, pin string, upstream func() string, what, got string) error {
	want, source, err := expectedSum(full, pin, upstream)
	var errs []error
	if err != nil {
		errs = append(errs, err)
	}
	if got != want {
		errs = append(errs, fmt.Errorf("%s %s, %s %s", algo, got, source, want))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s: %w", what, errors.Join(errs...))
	}
	return nil
}

// pinUpdate sets one pin: field (one of pinFields) of the entry of list format with the name, version and
// classifier given.
type pinUpdate struct {
	Format, Name, Version, Classifier string
	Field, Sum                        string
}

var (
	listStart = regexp.MustCompile(`^  "([^"]+)": \[`)
	pinField  = regexp.MustCompile(`, "(?:` + strings.Join(pinFields, "|") + `)": "[^"]*"`)
)

// rewritePins applies updates to packages.json's text, one entry per line, keeping everything else as it is: an
// entry's old pins are replaced, and the new one goes before its "pr" (or "why") field. Every update must match
// exactly one entry, and an entry has one pin (its format's).
func rewritePins(src []byte, updates []pinUpdate) ([]byte, error) {
	applied := make([]int, len(updates))
	lines := bytes.Split(src, []byte("\n"))
	list := ""
	for i, line := range lines {
		s := string(line)
		if m := listStart.FindStringSubmatch(s); m != nil {
			list = m[1]
			continue
		}
		body := strings.TrimSuffix(strings.TrimSpace(s), ",")
		if list == "" || !strings.HasPrefix(body, "{") || !strings.HasSuffix(body, "}") {
			continue
		}
		var e struct{ Name, Version, Classifier string }
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			return nil, fmt.Errorf("packages.json line %d: %w", i+1, err)
		}
		for j, u := range updates {
			if u.Format != list || u.Name != e.Name || u.Version != e.Version || u.Classifier != e.Classifier {
				continue
			}
			if !slices.Contains(pinFields, u.Field) {
				return nil, fmt.Errorf("%s %s@%s: %q is not a pin field", u.Format, u.Name, u.Version, u.Field)
			}
			s = pinField.ReplaceAllString(s, "")
			pin := fmt.Sprintf(`, %q: %q`, u.Field, u.Sum)
			at := strings.Index(s, `, "pr":`)
			if at < 0 {
				at = strings.Index(s, `, "why":`)
			}
			if at < 0 {
				at = strings.LastIndex(s, " }")
			}
			if at < 0 {
				return nil, fmt.Errorf("packages.json line %d: no place for the pin", i+1)
			}
			s = s[:at] + pin + s[at:]
			applied[j]++
		}
		lines[i] = []byte(s)
	}
	for j, u := range updates {
		if applied[j] != 1 {
			return nil, fmt.Errorf("%s %s@%s: matched %d entries of packages.json, want 1", u.Format, u.Name, u.Version, applied[j])
		}
	}
	return bytes.Join(lines, []byte("\n")), nil
}
