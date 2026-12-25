// SPDX-License-Identifier: Apache-2.0

package bazel

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// moduleDecl is what a MODULE.bazel's module() call declares.
type moduleDecl struct {
	Name               string
	Version            string
	CompatibilityLevel int
}

// token is a Starlark token, as far as reading module() needs: identifiers, literals and punctuation.
type token struct {
	kind  byte // 'i' identifier, 's' string, 'n' number, 'p' punctuation, '\n' a newline outside brackets
	text  string
	value string // a string literal's value
}

// maxTokens bounds how much of a MODULE.bazel is read.
const maxTokens = 1 << 20

// tokenize splits Starlark source into tokens. Comments are dropped; newlines inside brackets are too.
func tokenize(src string) ([]token, error) {
	var out []token
	depth := 0
	for i := 0; i < len(src); {
		if len(out) > maxTokens {
			return nil, errors.New("too long")
		}
		c := src[i]
		switch {
		case c == '\n':
			if depth == 0 {
				out = append(out, token{kind: '\n'})
			}
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			i++
		case c == '\\' && i+1 < len(src) && src[i+1] == '\n':
			i += 2 // a line continuation
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case isIdentStart(c):
			j := i
			for j < len(src) && (isIdentStart(src[j]) || isDigit(src[j])) {
				j++
			}
			// A string prefix: r"...", b"...", rb"..." and so on.
			if j < len(src) && (src[j] == '"' || src[j] == '\'') && j-i <= 2 && strings.Trim(strings.ToLower(src[i:j]), "rb") == "" {
				raw := strings.ContainsAny(src[i:j], "rR")
				v, n, err := readString(src[j:], raw)
				if err != nil {
					return nil, err
				}
				out = append(out, token{kind: 's', text: src[i : j+n], value: v})
				i = j + n
				continue
			}
			out = append(out, token{kind: 'i', text: src[i:j]})
			i = j
		case isDigit(c):
			j := i
			for j < len(src) && (isIdentStart(src[j]) || isDigit(src[j]) || src[j] == '.') {
				j++
			}
			out = append(out, token{kind: 'n', text: src[i:j]})
			i = j
		case c == '"' || c == '\'':
			v, n, err := readString(src[i:], false)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: 's', text: src[i : i+n], value: v})
			i += n
		default:
			switch c {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				if depth > 0 {
					depth--
				}
			}
			out = append(out, token{kind: 'p', text: string(c)})
			i++
		}
	}
	return out, nil
}

func isIdentStart(c byte) bool { return c == '_' || (c|0x20) >= 'a' && (c|0x20) <= 'z' }
func isDigit(c byte) bool      { return c >= '0' && c <= '9' }

// readString reads the string literal s starts with, returning its value and length. Escapes other than the
// common ones are kept as written: module names and versions have none.
func readString(s string, raw bool) (string, int, error) {
	q := s[0]
	triple := len(s) >= 3 && s[1] == q && s[2] == q
	i, delim := 1, string(q)
	if triple {
		i, delim = 3, strings.Repeat(string(q), 3)
	}
	var b strings.Builder
	for i < len(s) {
		if strings.HasPrefix(s[i:], delim) {
			return b.String(), i + len(delim), nil
		}
		c := s[i]
		switch {
		case c == '\n' && !triple:
			return "", 0, errors.New("a string is not closed on its line")
		case c == '\\' && i+1 < len(s):
			if raw {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
			} else {
				switch e := s[i+1]; e {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case '\\', '\'', '"':
					b.WriteByte(e)
				case '\n':
				default:
					b.WriteByte(c)
					b.WriteByte(e)
				}
			}
			i += 2
		default:
			b.WriteByte(c)
			i++
		}
	}
	return "", 0, errors.New("a string is not closed")
}

// parseModuleFile reads the module() call of a MODULE.bazel: at the top level, once, with literal name and version
// (and compatibility_level) arguments, as a registry's module files have it.
func parseModuleFile(src []byte) (moduleDecl, error) {
	toks, err := tokenize(string(src))
	if err != nil {
		return moduleDecl{}, fmt.Errorf("MODULE.bazel: %w", err)
	}
	var d moduleDecl
	found := false
	depth := 0
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == 'p' {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
			continue
		}
		start := i == 0 || toks[i-1].kind == '\n' || (toks[i-1].kind == 'p' && toks[i-1].text == ";")
		if depth != 0 || !start || t.kind != 'i' || t.text != "module" || i+1 >= len(toks) || toks[i+1].text != "(" {
			continue
		}
		if found {
			return moduleDecl{}, errors.New("MODULE.bazel calls module() more than once")
		}
		found = true
		end, err := readModuleArgs(toks, i+2, &d)
		if err != nil {
			return moduleDecl{}, fmt.Errorf("MODULE.bazel: module(): %w", err)
		}
		i = end
	}
	switch {
	case !found:
		return moduleDecl{}, errors.New("MODULE.bazel has no module() call naming the module")
	case !validName(d.Name):
		return moduleDecl{}, fmt.Errorf("MODULE.bazel: module(name = %q) is not a valid module name (lowercase letters, digits, ., - and _, starting with a letter)", d.Name)
	case !validVersion(d.Version):
		return moduleDecl{}, fmt.Errorf("MODULE.bazel: module(version = %q) is not a valid version: a registry module declares its version", d.Version)
	}
	return d, nil
}

// readModuleArgs reads module()'s keyword arguments from toks[i:], returning the index of its closing ")".
func readModuleArgs(toks []token, i int, d *moduleDecl) (int, error) {
	seen := map[string]bool{}
	for i < len(toks) {
		if toks[i].text == ")" && toks[i].kind == 'p' {
			return i, nil
		}
		if toks[i].kind != 'i' || i+2 >= len(toks) || toks[i+1].text != "=" {
			return 0, errors.New("expected keyword arguments")
		}
		key := toks[i].text
		if seen[key] {
			return 0, fmt.Errorf("%s is given twice", key)
		}
		seen[key] = true
		i += 2
		// The value: up to the next "," or ")" at this level.
		start, depth := i, 0
	value:
		for ; i < len(toks); i++ {
			if toks[i].kind != 'p' {
				continue
			}
			switch toks[i].text {
			case "(", "[", "{":
				depth++
				continue
			case ")", "]", "}":
				if depth > 0 {
					depth--
					continue
				}
			}
			if toks[i].text == "," || toks[i].text == ")" {
				break value
			}
		}
		if i >= len(toks) {
			return 0, errors.New("not closed")
		}
		val := toks[start:i]
		switch key {
		case "name", "version":
			if len(val) != 1 || val[0].kind != 's' {
				return 0, fmt.Errorf("%s is not a string literal", key)
			}
			if key == "name" {
				d.Name = val[0].value
			} else {
				d.Version = val[0].value
			}
		case "compatibility_level":
			n, err := strconv.Atoi(joinText(val))
			if err != nil || n < 0 {
				return 0, errors.New("compatibility_level is not a non-negative integer")
			}
			d.CompatibilityLevel = n
		}
		if toks[i].text == "," {
			i++
		}
	}
	return 0, errors.New("not closed")
}

func joinText(ts []token) string {
	var b strings.Builder
	for _, t := range ts {
		b.WriteString(t.text)
	}
	return b.String()
}
