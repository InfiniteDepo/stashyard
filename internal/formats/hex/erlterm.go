// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A package's metadata.config is a sequence of Erlang terms, each ended by a dot: {Key, Value} pairs whose keys
// are binaries. readTerms reads the subset hex_core writes (and its safe_erl_term reader accepts): binaries,
// strings, atoms, integers, lists, tuples and maps. It never evaluates anything and bounds its nesting.

// term is a decoded Erlang term: string (a binary or string), atom, int64, []term (a list), tuple or termMap.
type (
	term    any
	atom    string
	tuple   []term
	termMap [][2]term
)

const maxTermDepth = 32

var errTerm = errors.New("metadata.config is not a list of Erlang terms")

type termReader struct {
	s     string
	pos   int
	depth int
}

// readTerms reads the dot-ended terms of s.
func readTerms(s string) ([]term, error) {
	r := &termReader{s: s}
	var out []term
	for {
		r.space()
		if r.pos == len(r.s) {
			return out, nil
		}
		t, err := r.term()
		if err != nil {
			return nil, err
		}
		r.space()
		if !r.eat(".") {
			return nil, fmt.Errorf("%w: a term does not end with a dot at byte %d", errTerm, r.pos)
		}
		out = append(out, t)
	}
}

func (r *termReader) space() {
	for r.pos < len(r.s) {
		c := r.s[r.pos]
		switch {
		case c <= ' ':
			r.pos++
		case c == '%': // a comment, to the end of the line
			for r.pos < len(r.s) && r.s[r.pos] != '\n' {
				r.pos++
			}
		default:
			return
		}
	}
}

func (r *termReader) eat(tok string) bool {
	if strings.HasPrefix(r.s[r.pos:], tok) {
		r.pos += len(tok)
		return true
	}
	return false
}

func (r *termReader) fail(what string) error {
	return fmt.Errorf("%w: %s at byte %d", errTerm, what, r.pos)
}

func (r *termReader) term() (term, error) {
	if r.depth++; r.depth > maxTermDepth {
		return nil, r.fail("terms nested too deeply")
	}
	defer func() { r.depth-- }()
	r.space()
	if r.pos == len(r.s) {
		return nil, r.fail("unexpected end")
	}
	switch c := r.s[r.pos]; {
	case r.eat("<<"):
		return r.binary()
	case c == '"':
		return r.quoted('"')
	case c == '\'':
		s, err := r.quoted('\'')
		return atom(s), err
	case c == '[':
		r.pos++
		items, err := r.seq("]")
		return items, err
	case c == '{':
		r.pos++
		items, err := r.seq("}")
		return tuple(items), err
	case r.eat("#{"):
		return r.mapBody()
	case c == '-' || (c >= '0' && c <= '9'):
		return r.integer()
	case c >= 'a' && c <= 'z':
		start := r.pos
		for r.pos < len(r.s) && isAtomChar(r.s[r.pos]) {
			r.pos++
		}
		return atom(r.s[start:r.pos]), nil
	}
	return nil, r.fail("unexpected character")
}

func isAtomChar(c byte) bool {
	return c == '_' || c == '@' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// seq reads comma-separated terms up to end.
func (r *termReader) seq(end string) ([]term, error) {
	out := []term{}
	r.space()
	if r.eat(end) {
		return out, nil
	}
	for {
		t, err := r.term()
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		r.space()
		if r.eat(end) {
			return out, nil
		}
		if !r.eat(",") {
			return nil, r.fail("expected a comma")
		}
	}
}

func (r *termReader) mapBody() (term, error) {
	out := termMap{}
	r.space()
	if r.eat("}") {
		return out, nil
	}
	for {
		k, err := r.term()
		if err != nil {
			return nil, err
		}
		r.space()
		if !r.eat("=>") {
			return nil, r.fail("expected =>")
		}
		v, err := r.term()
		if err != nil {
			return nil, err
		}
		out = append(out, [2]term{k, v})
		r.space()
		if r.eat("}") {
			return out, nil
		}
		if !r.eat(",") {
			return nil, r.fail("expected a comma")
		}
	}
}

func (r *termReader) integer() (term, error) {
	start := r.pos
	if r.pos < len(r.s) && r.s[r.pos] == '-' {
		r.pos++
	}
	for r.pos < len(r.s) && r.s[r.pos] >= '0' && r.s[r.pos] <= '9' {
		r.pos++
	}
	n, err := strconv.ParseInt(r.s[start:r.pos], 10, 64)
	if err != nil {
		return nil, r.fail("invalid integer")
	}
	return n, nil
}

// binary reads a binary after its "<<": <<>>, <<"text">>, <<"text"/utf8>> or bytes <<104,105>>.
func (r *termReader) binary() (term, error) {
	var b []byte
	r.space()
	if r.eat(">>") {
		return "", nil
	}
	for {
		r.space()
		if r.pos < len(r.s) && r.s[r.pos] == '"' {
			s, err := r.quoted('"')
			if err != nil {
				return nil, err
			}
			if r.eat("/utf8") {
				b = append(b, s...)
			} else {
				// Without /utf8 each character is one byte (Latin-1).
				for _, c := range s {
					if c > 0xff {
						return nil, r.fail("a character above 255 in a byte string")
					}
					b = append(b, byte(c)) //nolint:gosec // G115: at most 255 (above)
				}
			}
		} else {
			t, err := r.integer()
			if err != nil {
				return nil, err
			}
			n := t.(int64)
			if n < 0 || n > 255 {
				return nil, r.fail("a byte out of range")
			}
			b = append(b, byte(n))
		}
		r.space()
		if r.eat(">>") {
			return string(b), nil
		}
		if !r.eat(",") {
			return nil, r.fail("expected a comma in a binary")
		}
	}
}

// quoted reads a quoted string or atom, with Erlang's escapes, as UTF-8.
func (r *termReader) quoted(q byte) (string, error) {
	r.pos++ // the opening quote
	var b strings.Builder
	for r.pos < len(r.s) {
		c := r.s[r.pos]
		switch c {
		case q:
			r.pos++
			return b.String(), nil
		case '\\':
			r.pos++
			if r.pos == len(r.s) {
				return "", r.fail("unterminated escape")
			}
			e := r.s[r.pos]
			r.pos++
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 's':
				b.WriteByte(' ')
			case 'e':
				b.WriteByte(27)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'v':
				b.WriteByte('\v')
			case 'd':
				b.WriteByte(127)
			case 'x':
				hexDigits := ""
				if r.pos < len(r.s) && r.s[r.pos] == '{' {
					end := strings.IndexByte(r.s[r.pos:], '}')
					if end < 0 {
						return "", r.fail("unterminated \\x{...}")
					}
					hexDigits, r.pos = r.s[r.pos+1:r.pos+end], r.pos+end+1
				} else if r.pos+2 <= len(r.s) {
					hexDigits, r.pos = r.s[r.pos:r.pos+2], r.pos+2
				}
				n, err := strconv.ParseUint(hexDigits, 16, 32)
				if err != nil || n > utf8.MaxRune {
					return "", r.fail("invalid \\x escape")
				}
				b.WriteRune(rune(n))
			default:
				if e >= '0' && e <= '7' {
					n := int(e - '0')
					for i := 0; i < 2 && r.pos < len(r.s) && r.s[r.pos] >= '0' && r.s[r.pos] <= '7'; i++ {
						n = n*8 + int(r.s[r.pos]-'0')
						r.pos++
					}
					b.WriteRune(rune(n))
				} else {
					b.WriteByte(e) // \\, \", \' and any other character as itself
				}
			}
		default:
			ch, size := utf8.DecodeRuneInString(r.s[r.pos:])
			if ch == utf8.RuneError && size == 1 {
				// Not UTF-8: a Latin-1 file; take the byte as its character.
				ch = rune(c)
			}
			b.WriteRune(ch)
			r.pos += size
		}
	}
	return "", r.fail("unterminated string")
}

// proplist returns the {Key, Value} pairs of a list (or the entries of a map) with string keys.
func proplist(t term) (map[string]term, bool) {
	out := map[string]term{}
	switch v := t.(type) {
	case []term:
		for _, it := range v {
			tp, ok := it.(tuple)
			if !ok || len(tp) != 2 {
				return nil, false
			}
			k, ok := tp[0].(string)
			if !ok {
				if a, isAtom := tp[0].(atom); isAtom {
					k, ok = string(a), true
				}
			}
			if !ok {
				return nil, false
			}
			out[k] = tp[1]
		}
		return out, true
	case termMap:
		for _, kv := range v {
			k, ok := kv[0].(string)
			if !ok {
				return nil, false
			}
			out[k] = kv[1]
		}
		return out, true
	}
	return nil, false
}

func termString(t term) string {
	switch v := t.(type) {
	case string:
		return v
	case []term: // an Erlang string written as a list of characters
		var b strings.Builder
		for _, c := range v {
			n, ok := c.(int64)
			if !ok || n < 0 || n > utf8.MaxRune {
				return ""
			}
			b.WriteRune(rune(n))
		}
		return b.String()
	}
	return ""
}

func termBool(t term) bool { a, ok := t.(atom); return ok && a == "true" }
