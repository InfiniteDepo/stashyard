// SPDX-License-Identifier: Apache-2.0

package pathmatch

import (
	"strings"
	"testing"
)

// backtrack is the recursive matcher Match replaced, kept as the reference for its meaning. It takes time
// exponential in the number of wildcards on some inputs, so the tests give it only small ones.
func backtrack(p, s string) bool {
	for len(p) > 0 {
		switch {
		case strings.HasPrefix(p, "**"):
			rest := strings.TrimPrefix(p[2:], "/")
			if rest == "" {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if (i == 0 || s[i-1] == '/') && backtrack(rest, s[i:]) {
					return true
				}
			}
			return false
		case p[0] == '*':
			rest := p[1:]
			for i := 0; i <= len(s); i++ {
				if backtrack(rest, s[i:]) {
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

// words returns every string of length 0 to n over alphabet.
func words(alphabet string, n int) []string {
	out, layer := []string{""}, []string{""}
	for range n {
		var next []string
		for _, w := range layer {
			for _, c := range alphabet {
				next = append(next, w+string(c))
			}
		}
		out, layer = append(out, next...), next
	}
	return out
}

// TestMatchEquivalent compares Match with the old matcher on every short pattern and path over an alphabet that
// has each kind of pattern character, validated or not.
func TestMatchEquivalent(t *testing.T) {
	paths := words("ab/", 6)
	for _, p := range words("a/*?", 6) {
		for _, s := range paths {
			if got, want := Match(p, s), backtrack(p, s); got != want {
				t.Fatalf("Match(%q, %q) = %v, the old matcher %v", p, s, got, want)
			}
		}
	}
}

func FuzzMatchEquivalent(f *testing.F) {
	f.Add("**/*.jar", "com/example/app.jar")
	f.Add("a/**/z", "a/b/c/z")
	f.Add("*a*?/**", "xa/b")
	f.Fuzz(func(t *testing.T, pattern, path string) {
		// The old matcher is exponential in the wildcards: keep its inputs small.
		if len(pattern) > 24 || len(path) > 64 || strings.Count(pattern, "*")+strings.Count(pattern, "?") > 6 {
			return
		}
		if got, want := Match(pattern, path), backtrack(pattern, path); got != want {
			t.Errorf("Match(%q, %q) = %v, the old matcher %v", pattern, path, got, want)
		}
	})
}

// slowPattern and slowPath took the old matcher seconds: every way of spreading the a's over the stars is tried.
var (
	slowPattern = strings.Repeat("*a", 10)
	slowPath    = strings.Repeat("a", 40) + "b"
)

// TestMatchLinear bounds the steps the matcher takes, not its time, so a slow machine cannot fail it: at most a
// few per pair of pattern position and path character, and doubling the path about doubles them.
func TestMatchLinear(t *testing.T) {
	long := strings.Repeat("*a", MaxWildcards/2)
	for _, c := range []struct{ pattern, path string }{
		{slowPattern, slowPath},
		{long, strings.Repeat("a", 2048) + "b"},
		{long, strings.Repeat("a/", 1024) + "b"},
		{strings.Repeat("**/a/", MaxWildcards), strings.Repeat("a/", 1024) + "b"},
		{strings.Repeat("?*", MaxWildcards/2), strings.Repeat("a", 2048) + "/"},
	} {
		ok, steps := match(c.pattern, c.path)
		if ok {
			t.Fatalf("%.20q matched %.20q", c.pattern, c.path)
		}
		if bound := 2 * (len(c.pattern) + 1) * (len(c.path) + 1); steps > bound {
			t.Errorf("%.20q on %d bytes: %d steps, over %d", c.pattern, len(c.path), steps, bound)
		}
		// Twice as many, give or take the steps filling the set of positions at the start.
		_, twice := match(c.pattern, c.path+c.path)
		if twice > 2*steps+2*(len(c.pattern)+1)*(len(c.pattern)+1) {
			t.Errorf("%.20q: %d steps on %d bytes, %d on twice as many", c.pattern, steps, len(c.path), twice)
		}
	}
}

func BenchmarkMatchWorstCase(b *testing.B) {
	for b.Loop() {
		Match(slowPattern, slowPath)
	}
}

func BenchmarkMatchLongest(b *testing.B) {
	long, path := strings.Repeat("*a", MaxWildcards/2), strings.Repeat("a", 4096)+"b"
	for b.Loop() {
		Match(long, path)
	}
}
