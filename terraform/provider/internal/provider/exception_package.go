// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/package-url/packageurl-go"
)

// purlName is how the server names a package of one package URL type (internal/vuln, the formats' osv.go): the
// namespace joined to the name with sep (none when sep is empty), made comparable by normalize.
type purlName struct {
	sep       string
	normalize func(string) string
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// purlNames are the server's language package URL types. Distribution types (deb, rpm, apk) are named by their
// release ecosystem, such as Debian:12/curl (distroEcosystem).
var purlNames = map[string]purlName{
	"npm":      {sep: "/"},
	"swift":    {sep: "/", normalize: strings.ToLower},
	"nuget":    {normalize: strings.ToLower},
	"golang":   {sep: "/", normalize: strings.ToLower},
	"cran":     {},
	"pypi":     {normalize: func(s string) string { return strings.ToLower(pypiSeparators.ReplaceAllString(s, "-")) }},
	"maven":    {sep: ":"},
	"composer": {sep: "/", normalize: strings.ToLower},
	"pub":      {},
	"gem":      {},
	"conan":    {normalize: strings.ToLower},
	"cargo":    {},
}

var distroVersionRE = regexp.MustCompile(`(\d+(?:\.\d+)?)`)

var debianCodenames = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

// rpmEcosystems are the ecosystems of rpm package URL namespaces, and whether their releases keep the minor version.
var rpmEcosystems = map[string]struct {
	name  string
	minor bool
}{
	"almalinux": {"AlmaLinux", false}, "rocky": {"Rocky Linux", false}, "rocky-linux": {"Rocky Linux", false},
	"redhat": {"Red Hat", false}, "rhel": {"Red Hat", false},
	"amzn": {"Amazon Linux", false}, "amazon": {"Amazon Linux", false},
	"suse": {"SUSE Linux Enterprise", true}, "sles": {"SUSE Linux Enterprise", true},
	"opensuse": {"openSUSE Leap", true}, "opensuse-leap": {"openSUSE Leap", true},
}

// distroEcosystem is the OSV ecosystem, with its release, of a distribution package URL's namespace and distro
// qualifier, as the server works it out (the Release functions of internal/formats/apt, apk and rpm, osv.go): such
// as Debian:12 for pkg:deb/debian/curl?distro=bookworm. ok is false for a type that is not a distribution's, and
// for a namespace or release the server refuses.
func distroEcosystem(typ, ns, distro string) (eco string, isDistro, ok bool) {
	switch typ {
	case "deb":
		d := strings.TrimPrefix(strings.TrimPrefix(distro, "debian-"), "ubuntu-")
		switch ns {
		case "debian":
			if v, ok := debianCodenames[d]; ok {
				d = v
			}
			if m := distroVersionRE.FindString(d); m != "" {
				return "Debian:" + strings.Split(m, ".")[0], true, true
			}
		case "ubuntu":
			if m := distroVersionRE.FindString(d); m != "" && strings.Contains(m, ".") {
				return "Ubuntu:" + m, true, true
			}
		}
		return "", true, false
	case "apk":
		parts := strings.Split(strings.TrimPrefix(strings.TrimPrefix(distro, "alpine-"), "v"), ".")
		if ns != "alpine" || len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", true, false
		}
		return "Alpine:v" + parts[0] + "." + parts[1], true, true
	case "rpm":
		e, known := rpmEcosystems[ns]
		m := distroVersionRE.FindString(distro)
		if !known || m == "" {
			return "", true, false
		}
		if !e.minor {
			m = strings.Split(m, ".")[0]
		}
		if y, err := strconv.Atoi(m); err == nil && e.name == "Amazon Linux" && y >= 2010 && y < 2022 {
			m = "1" // Amazon Linux 1's releases are named by date (2018.03)
		}
		return e.name + ":" + m, true, true
	}
	return "", false, false
}

// packageKey is what the server keeps of a language package URL without a version: its type and normalised name.
// For a type the provider does not know, the name alone (known is false). The server writes a package back as the
// package URL of that key, so pkg:npm/@angular/core comes back as pkg:npm/%40angular/core and pkg:pypi/Foo_Bar as
// pkg:pypi/foo-bar.
func packageKey(s string) (key string, known, ok bool) {
	p, err := packageurl.FromString(s)
	if err != nil {
		return "", false, false
	}
	typ := strings.ToLower(p.Type)
	t, known := purlNames[typ]
	if !known {
		return p.Name, false, true
	}
	name := p.Name
	if p.Namespace != "" && t.sep != "" {
		name = p.Namespace + t.sep + p.Name
	}
	if t.normalize != nil {
		name = t.normalize(name)
	}
	return typ + "|" + name, true, true
}

// samePackage reports whether the configured package a is the one the server wrote as b.
func samePackage(a, b string) bool {
	// A distribution package comes back as <ecosystem with its release>/<name>: another release is another package.
	if p, err := packageurl.FromString(a); err == nil {
		if eco, isDistro, ok := distroEcosystem(strings.ToLower(p.Type), p.Namespace, p.Qualifiers.Map()["distro"]); isDistro {
			return ok && b == eco+"/"+p.Name
		}
	}
	ka, known, ok := packageKey(a)
	if !ok {
		return false
	}
	if known {
		kb, knownB, okB := packageKey(b)
		return okB && knownB && ka == kb
	}
	// A package of a type the provider does not know: by its name.
	i := strings.LastIndex(b, "/")
	return !strings.HasPrefix(b, "pkg:") && i > 0 && b[i+1:] == ka
}

// sameReason: the server trims the reason, so a heredoc's final newline is no change.
func sameReason(a, b string) bool { return strings.TrimSpace(a) == strings.TrimSpace(b) }

// keepEquivalent plans the state value when the configuration means the same, as after an import, where the state
// holds the server's spelling. It comes before RequiresReplace, which then sees no change.
type keepEquivalent struct {
	eq   func(a, b string) bool
	what string
}

func (m keepEquivalent) Description(context.Context) string {
	return "A configured value that means the same as the state's, as the server writes it (" + m.what + "), is no change."
}

func (m keepEquivalent) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

func (m keepEquivalent) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() || req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if c, s := req.ConfigValue.ValueString(), req.StateValue.ValueString(); c != s && m.eq(c, s) {
		resp.PlanValue = req.StateValue
	}
}
