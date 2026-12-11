// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"bytes"
	"regexp"
	"strings"
)

// Ruby's Marshal format (version 4.8), the encoding of the legacy index (specs.4.8.gz) and of quick gemspecs
// (quick/Marshal.4.8/*.gemspec.rz), which gem and Bundler read. Only what those documents need is written.

// rbSym is a Ruby Symbol.
type rbSym string

// rbHash is a Ruby Hash, in insertion order.
type rbHash [][2]any

// rbUserMarshal is an object whose class defines marshal_dump (Gem::Version, Gem::Requirement): Data is what
// marshal_dump returns.
type rbUserMarshal struct {
	Class string
	Data  any
}

// rbUserDef is an object whose class defines _dump (Gem::Specification): Data is the binary string _dump returns.
type rbUserDef struct {
	Class string
	Data  []byte
}

// rbObject is a plain object with instance variables (names with their "@").
type rbObject struct {
	Class string
	IVars [][2]any
}

type marshaler struct {
	buf  bytes.Buffer
	syms map[string]int
}

// marshal encodes v as Marshal.dump would.
func marshal(v any) []byte {
	m := &marshaler{syms: map[string]int{}}
	m.buf.Write([]byte{4, 8})
	m.value(v)
	return m.buf.Bytes()
}

func (m *marshaler) value(v any) {
	switch v := v.(type) {
	case nil:
		m.buf.WriteByte('0')
	case bool:
		if v {
			m.buf.WriteByte('T')
		} else {
			m.buf.WriteByte('F')
		}
	case int:
		m.buf.WriteByte('i')
		m.int(v)
	case string: // a UTF-8 String: the bytes, then the encoding as an instance variable (E: true)
		m.buf.WriteByte('I')
		m.buf.WriteByte('"')
		m.bytes([]byte(v))
		m.int(1)
		m.symbol("E")
		m.buf.WriteByte('T')
	case []string:
		m.buf.WriteByte('[')
		m.int(len(v))
		for _, e := range v {
			m.value(e)
		}
	case []any:
		m.buf.WriteByte('[')
		m.int(len(v))
		for _, e := range v {
			m.value(e)
		}
	case rbSym:
		m.symbol(string(v))
	case rbHash:
		m.buf.WriteByte('{')
		m.int(len(v))
		for _, kv := range v {
			m.value(kv[0])
			m.value(kv[1])
		}
	case rbUserMarshal:
		m.buf.WriteByte('U')
		m.symbol(v.Class)
		m.value(v.Data)
	case rbUserDef:
		m.buf.WriteByte('u')
		m.symbol(v.Class)
		m.bytes(v.Data)
	case rbObject:
		m.buf.WriteByte('o')
		m.symbol(v.Class)
		m.int(len(v.IVars))
		for _, kv := range v.IVars {
			m.value(kv[0])
			m.value(kv[1])
		}
	default:
		panic("marshal: unsupported type") // a programming error: every caller builds values of the types above
	}
}

func (m *marshaler) symbol(s string) {
	if i, ok := m.syms[s]; ok {
		m.buf.WriteByte(';')
		m.int(i)
		return
	}
	m.syms[s] = len(m.syms)
	m.buf.WriteByte(':')
	m.bytes([]byte(s))
}

func (m *marshaler) bytes(b []byte) {
	m.int(len(b))
	m.buf.Write(b)
}

// int writes Marshal's variable-length integer.
func (m *marshaler) int(n int) {
	switch {
	case n == 0:
		m.buf.WriteByte(0)
	case n > 0 && n < 123:
		m.buf.WriteByte(byte(n + 5))
	case n < 0 && n > -124:
		m.buf.WriteByte(byte(n - 5)) // #nosec G115 -- Marshal writes small negatives as their low byte
	default:
		var b []byte
		for i := 0; i < 4; i++ {
			b = append(b, byte(n>>(8*i))) // #nosec G115 -- the low byte, little-endian two's complement
			if (n >= 0 && n>>(8*(i+1)) == 0) || (n < 0 && n>>(8*(i+1)) == -1) {
				break
			}
		}
		if n >= 0 {
			m.buf.WriteByte(byte(len(b))) // #nosec G115 -- at most 4
		} else {
			m.buf.WriteByte(byte(-len(b))) // #nosec G115 -- the negated count, -1 to -4, as its low byte
		}
		m.buf.Write(b)
	}
}

// rbVersion is a Gem::Version.
func rbVersion(v string) rbUserMarshal { return rbUserMarshal{Class: "Gem::Version", Data: []any{v}} }

// rbRequirement is a Gem::Requirement; no constraints means ">= 0".
func rbRequirement(reqs [][2]string) rbUserMarshal {
	if len(reqs) == 0 {
		reqs = [][2]string{{">=", "0"}}
	}
	list := make([]any, 0, len(reqs))
	for _, r := range reqs {
		list = append(list, []any{r[0], rbVersion(r[1])})
	}
	return rbUserMarshal{Class: "Gem::Requirement", Data: []any{list}}
}

var (
	digitsRE   = regexp.MustCompile(`^\d+(\.\d+)?$`)
	osPatterns = []struct {
		re *regexp.Regexp
		os string
		// version is the submatch holding the OS version (0: none).
		version int
	}{
		{regexp.MustCompile(`aix(\d+)?`), "aix", 1},
		{regexp.MustCompile(`cygwin`), "cygwin", 0},
		{regexp.MustCompile(`darwin(\d+)?`), "darwin", 1},
		{regexp.MustCompile(`^macruby$`), "macruby", 0},
		{regexp.MustCompile(`freebsd(\d+)?`), "freebsd", 1},
		{regexp.MustCompile(`^java$|^jruby$`), "java", 0},
		{regexp.MustCompile(`^java([\d.]*)`), "java", 1},
		{regexp.MustCompile(`^dalvik(\d+)?$`), "dalvik", 1},
		{regexp.MustCompile(`^dotnet$`), "dotnet", 0},
		{regexp.MustCompile(`^dotnet([\d.]*)`), "dotnet", 1},
		{regexp.MustCompile(`linux-?(\w+)?`), "linux", 1},
		{regexp.MustCompile(`mingw32`), "mingw32", 0},
		{regexp.MustCompile(`mingw-?(\w+)?`), "mingw", 1},
		{regexp.MustCompile(`netbsdelf`), "netbsdelf", 0},
		{regexp.MustCompile(`openbsd(\d+\.\d+)?`), "openbsd", 1},
		{regexp.MustCompile(`solaris(\d+\.\d+)?`), "solaris", 1},
		{regexp.MustCompile(`wasi`), "wasi", 0},
	}
	i86RE   = regexp.MustCompile(`i\d86`)
	mswinRE = regexp.MustCompile(`(mswin\d+)(_(\d+))?`)
)

// rbPlatform is the platform as Gem::Specification keeps it: the string "ruby", or a Gem::Platform parsed from
// the platform string as Gem::Platform.new does.
func rbPlatform(p string) any {
	if p == "" || p == "ruby" {
		return "ruby"
	}
	arch := strings.Split(p, "-")
	if len(arch) > 2 && !digitsRE.MatchString(arch[len(arch)-1]) { // x86_64-linux-musl: the libc joins the OS
		arch[len(arch)-2] += "-" + arch[len(arch)-1]
		arch = arch[:len(arch)-1]
	}
	cpu := arch[0]
	arch = arch[1:]
	if i86RE.MatchString(cpu) {
		cpu = "x86"
	}
	cpuV := any(cpu)
	var osV, verV any
	switch {
	case len(arch) == 2 && digitsRE.MatchString(arch[1]):
		osV, verV = arch[0], arch[1]
	default:
		os := cpu
		if len(arch) > 0 {
			os = arch[0]
		} else {
			cpuV = nil
		}
		osV = "unknown"
		if m := mswinRE.FindStringSubmatch(os); m != nil {
			osV = m[1]
			if m[3] != "" {
				verV = m[3]
			}
			if cpuV == nil && strings.HasSuffix(m[1], "32") {
				cpuV = "x86"
			}
			break
		}
		for _, pr := range osPatterns {
			if m := pr.re.FindStringSubmatch(os); m != nil {
				osV = pr.os
				if pr.version > 0 && m[pr.version] != "" {
					verV = m[pr.version]
				}
				break
			}
		}
	}
	return rbObject{Class: "Gem::Platform", IVars: [][2]any{{rbSym("@cpu"), cpuV}, {rbSym("@os"), osV}, {rbSym("@version"), verV}}}
}

// quickSpec is a gem's quick gemspec: Marshal.dump of the Gem::Specification, which _dump writes as an array.
func quickSpec(s *gemSpec) []byte {
	deps := make([]any, 0, len(s.Dependencies))
	for _, d := range s.Dependencies {
		typ := d.Type
		if typ == "" {
			typ = "runtime"
		}
		req := rbRequirement(d.Requirements)
		deps = append(deps, rbObject{Class: "Gem::Dependency", IVars: [][2]any{{rbSym("@name"), d.Name},
			{rbSym("@requirement"), req}, {rbSym("@type"), rbSym(typ)}, {rbSym("@prerelease"), false},
			{rbSym("@version_requirements"), req}}})
	}
	meta := rbHash{}
	for _, k := range sortedKeys(s.Metadata) {
		meta = append(meta, [2]any{k, s.Metadata[k]})
	}
	platform := s.Platform
	if platform == "" {
		platform = "ruby"
	}
	specVersion := s.SpecificationVersion
	if specVersion <= 0 {
		specVersion = 4
	}
	rubygemsVersion := s.RubygemsVersion
	if rubygemsVersion == "" {
		rubygemsVersion = "3.0.0"
	}
	var email any
	switch len(s.Email) {
	case 0:
	case 1:
		email = s.Email[0]
	default:
		email = s.Email
	}
	date := s.Date
	if !dateRE.MatchString(date) {
		date = "1980-01-02"
	}
	array := []any{rubygemsVersion, specVersion, s.Name, rbVersion(s.Version), date, s.Summary,
		rbRequirement(s.RequiredRuby), rbRequirement(s.RequiredRubygems), platform, deps, nil, email,
		nonNil(s.Authors), s.Description, s.Homepage, true, rbPlatform(platform), nonNil(s.Licenses), meta}
	return marshal(rbUserDef{Class: "Gem::Specification", Data: marshal(array)})
}

var dateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
