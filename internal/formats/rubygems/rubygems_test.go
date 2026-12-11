// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"bytes"
	"fmt"
	"testing"
)

func TestCandidates(t *testing.T) {
	for full, want := range map[string]string{
		"rack-3.0.0":                   "[{rack 3.0.0}]",
		"nokogiri-1.16.0-x86_64-linux": "[{nokogiri 1.16.0-x86_64-linux}]",
		"foo-2fa-1.0":                  "[{foo-2fa 1.0}]",
		"net-http-0.4.1":               "[{net-http 0.4.1}]",
		"rails-7.1.0.rc1":              "[{rails 7.1.0.rc1}]",
		"a-1-2":                        "[{a 1-2} {a-1 2}]",
		"nodash":                       "[]",
		"../x-1.0":                     "[]",
	} {
		if got := fmt.Sprint(candidates(full)); got != want {
			t.Errorf("candidates(%q) = %s, want %s", full, got, want)
		}
	}
}

// TestMarshal compares with what Ruby's Marshal.dump writes.
func TestMarshal(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want string
	}{
		{[]any{0, 1, 122, 123, -1, -123, -124, 255, 256, -256, 70000, nil, true, false},
			"\x04\x08[\x13i\x00i\x06i\x7fi\x01{i\xfai\x80i\xff\x84i\x01\xffi\x02\x00\x01i\xff\x00i\x03p\x11\x01\x30TF"},
		{[]any{"a", rbSym("b"), rbSym("b")}, "\x04\x08[\x08I\"\x06a\x06:\x06ET:\x06b;\x06"},
		{rbVersion("1.0"), "\x04\x08U:\x11Gem::Version[\x06I\"\x081.0\x06:\x06ET"},
	} {
		if got := marshal(tc.v); !bytes.Equal(got, []byte(tc.want)) {
			t.Errorf("marshal(%v) = %q, want %q", tc.v, got, tc.want)
		}
	}
}

func TestParseSpec(t *testing.T) {
	s, err := parseSpec([]byte("--- !ruby/object:Gem::Specification\nname: x\nversion: !ruby/object:Gem::Version\n  version: 1\n" +
		"email:\nauthors: A\n"))
	if err != nil || s.Version != "1" || s.Platform != "ruby" || len(s.Email) != 0 || fmt.Sprint(s.Authors) != "[A]" {
		t.Errorf("parseSpec = %+v, %v", s, err)
	}
	s, err = parseSpec([]byte("name: x\nversion:\n  version: 1.0-beta\nspecification_version: 99999999999\n"))
	if err != nil || s.Version != "1.0.pre.beta" || s.SpecificationVersion != 4 || s.fullName() != "x-1.0.pre.beta" {
		t.Errorf("hyphenated version = %+v, %v", s, err)
	}
	for _, bad := range []string{"name: ../x\nversion:\n  version: '1'\n", "name: x\nversion:\n  version: 1 2\n",
		"name: x\nversion:\n  version: '1'\nplatform: a/b\n",
		"name: x\nversion:\n  version: '1'\nrequired_ruby_version:\n  requirements:\n  - - '=~'\n    - version: '1'\n"} {
		if _, err := parseSpec([]byte(bad)); err == nil {
			t.Errorf("parseSpec(%q) accepted", bad)
		}
	}
}
