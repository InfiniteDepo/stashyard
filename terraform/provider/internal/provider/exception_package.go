// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"regexp"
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
// release ecosystem, such as Debian:12/curl, which only the server works out.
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

// packageKey is what the server keeps of a package URL without a version: its type and normalised name. For a
// distribution type, the name alone (ok is false). The server writes a package back as the package URL of that
// key, so pkg:npm/@angular/core comes back as pkg:npm/%40angular/core and pkg:pypi/Foo_Bar as pkg:pypi/foo-bar.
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
	ka, known, ok := packageKey(a)
	if !ok {
		return false
	}
	if known {
		kb, knownB, okB := packageKey(b)
		return okB && knownB && ka == kb
	}
	// A distribution package comes back as <ecosystem>/<name>.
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
