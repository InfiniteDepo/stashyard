// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// packageTypes maps Artifactory package types (lower case) to Stashyard formats.
var packageTypes = map[string]string{
	"alpine": "apk", "ansible": "ansible", "bazel": "bazel", "cargo": "cargo", "chef": "chef", "cocoapods": "cocoapods",
	"composer": "composer", "conan": "conan", "conda": "conda", "cran": "cran", "debian": "apt", "docker": "docker",
	"gems": "rubygems", "generic": "generic", "gitlfs": "gitlfs", "go": "go", "gradle": "maven", "helm": "helm",
	"hex": "hex", "huggingfaceml": "huggingface", "maven": "maven", "npm": "npm", "nuget": "nuget", "oci": "docker",
	"pub": "pub", "puppet": "puppet", "pypi": "pypi", "rpm": "rpm", "swift": "swift", "terraform": "terraform",
	"vagrant": "vagrant", "yum": "rpm",
}

// consumed are the keys mapped (or deliberately not reported) for each repository class.
var (
	commonConsumed = []string{"key", "rclass", "packageType", "description", "url", "includesPattern", "excludesPattern",
		"repoLayoutRef"}
	localConsumed   = []string{"handleReleases", "handleSnapshots"}
	remoteConsumed  = []string{"offline", "socketTimeoutMillis", "retrievalCachePeriodSecs", "username", "password"}
	virtualConsumed = []string{"repositories", "defaultDeploymentRepo"}
)

// informational are keys that describe an object rather than configure it; they are never reported.
var informational = map[string]bool{
	// users
	"lastLoggedIn": true, "lastLoggedInMillis": true, "realm": true, "uri": true, "groups": true, "email": true,
	"admin": true, "name": true, "internalPasswordDisabled": true, "offlineMode": true, "mfaStatus": true,
	"status": true, "userNames": true, "lastLoggedInClientIp": true, "lastLoggedInClientIP": true,
	// groups
	"description": true, "external": true, "groupName": true,
}

// defaults are Artifactory's defaults for settings with a non-zero default: a setting at one of its defaults is not
// reported. A setting not listed is reported when it is not empty, zero or false.
var defaults = map[string][]any{
	"checksumPolicyType":                   {"client-checksums"},
	"snapshotVersionBehavior":              {"unique", "non-unique"},
	"suppressPomConsistencyChecks":         {true, false},
	"dockerApiVersion":                     {"V1", "V2"},
	"blockPushingSchema1":                  {true, false},
	"dockerTagRetention":                   {json.Number("1")},
	"maxUniqueSnapshots":                   {json.Number("0")},
	"propertySets":                         {"artifactory"},
	"remoteRepoChecksumPolicyType":         {"generate-if-absent"},
	"storeArtifactsLocally":                {true},
	"listRemoteFolderItems":                {true, false},
	"blockMismatchingMimeTypes":            {true},
	"missedRetrievalCachePeriodSecs":       {json.Number("1800"), json.Number("7200")},
	"metadataRetrievalTimeoutSecs":         {json.Number("60")},
	"assumedOfflinePeriodSecs":             {json.Number("300")},
	"enableTokenAuthentication":            {true, false},
	"vcsType":                              {"GIT"},
	"vcsGitProvider":                       {"GITHUB", "ARTIFACTORY"},
	"vcsGitDownloadUrl":                    {""},
	"bowerRegistryUrl":                     {"https://registry.bower.io"},
	"pyPIRegistryUrl":                      {"https://pypi.org", "https://pypi.org/"},
	"pyPIRepositorySuffix":                 {"simple"},
	"composerRegistryUrl":                  {"https://packagist.org"},
	"podsSpecsRepoUrl":                     {"https://github.com/CocoaPods/Specs"},
	"nuget.feedContextPath":                {"api/v2"},
	"nuget.downloadContextPath":            {"api/v2/package"},
	"nuget.v3FeedUrl":                      {"https://api.nuget.org/v3/index.json"},
	"virtualRetrievalCachePeriodSecs":      {json.Number("600"), json.Number("7200")},
	"pomRepositoryReferencesCleanupPolicy": {"discard_active_reference"},
	"externalDependenciesPatterns":         {"**"},
	"profileUpdatable":                     {true},
	"handleReleases":                       {true},
	"handleSnapshots":                      {true},
	"xrayIndex":                            {false},
}

// credentialLike reports whether a setting may hold a secret; its value is never shown.
func credentialLike(key string) bool {
	k := strings.ToLower(key)
	for _, s := range []string{"password", "passphrase", "secret", "token", "credential", "apikey", "privatekey",
		"keypair", "certificate", "auth", "username"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// leftovers reports the keys of obj not in consumed (or informational) whose value is not a default, as notes.
func (b *builder) leftovers(kind, object string, obj map[string]any, consumed []string) {
	var keys []string
	for k := range obj {
		if !slices.Contains(consumed, k) && !informational[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.leftover(kind, object, k, obj[k])
	}
}

func (b *builder) leftover(kind, object, key string, v any) {
	if sub, ok := v.(map[string]any); ok {
		keys := make([]string, 0, len(sub))
		for k := range sub {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.leftover(kind, object, key+"."+k, sub[k])
		}
		return
	}
	if isDefault(key, v) {
		return
	}
	reason := "no Stashyard equivalent"
	if credentialLike(key) {
		reason += " (value not shown)"
	} else if s := showValue(v); s != "" {
		reason = "no Stashyard equivalent (Artifactory: " + s + ")"
	}
	b.note(kind, object, key, reason)
}

// isDefault reports whether v is empty, zero, false, or one of key's defaults.
func isDefault(key string, v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		if x == "" {
			return true
		}
	case bool:
		if !x {
			return true
		}
	case json.Number:
		if f, err := x.Float64(); err == nil && f == 0 {
			return true
		}
	case []any:
		rest := slices.DeleteFunc(slices.Clone(x), func(e any) bool { s, ok := e.(string); return ok && s == "" })
		if len(rest) == 0 {
			return true
		}
		for _, e := range rest {
			if !slices.Contains(defaults[key], e) {
				return false
			}
		}
		return true
	}
	return slices.Contains(defaults[key], v)
}

// showValue renders a scalar or a short list of scalars for a note, or "" for anything else.
func showValue(v any) string {
	switch x := v.(type) {
	case string:
		if len(x) > 80 {
			return strconv.Quote(x[:80] + "...")
		}
		return strconv.Quote(x)
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	case []any:
		if len(x) > 10 {
			return fmt.Sprintf("%d entries", len(x))
		}
		parts := make([]string, 0, len(x))
		for _, e := range x {
			s := showValue(e)
			if s == "" {
				return fmt.Sprintf("%d entries", len(x))
			}
			parts = append(parts, s)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return ""
}

func str(obj map[string]any, key string) string {
	s, _ := obj[key].(string)
	return s
}

func boolean(obj map[string]any, key string, def bool) bool {
	b, ok := obj[key].(bool)
	if !ok {
		return def
	}
	return b
}

func number(obj map[string]any, key string) (int64, bool) {
	n, ok := obj[key].(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func stringList(obj map[string]any, key string) []string {
	var out []string
	switch x := obj[key].(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(x, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

var invalidNameChars = regexp.MustCompile(`[^a-z0-9._-]+`)

// groupName turns an Artifactory group or permission target name into a Stashyard name: lower case, with runs of
// other characters replaced by '-'. It returns "" if nothing is left.
func groupName(s string) string {
	n := invalidNameChars.ReplaceAllString(strings.ToLower(s), "-")
	n = strings.TrimLeft(n, "._-")
	n = strings.TrimRight(n, "-")
	if len(n) > 128 {
		n = strings.TrimRight(n[:128], "-")
	}
	return n
}

var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,255}$`)

// normalize sorts a target's lists so that targets compare equal whatever order they were written in.
func normalize(t *iam.Target) {
	if t.Repositories == nil {
		t.Repositories = []string{}
	}
	if t.Paths == nil {
		t.Paths = []string{}
	}
	if t.Builds == nil {
		t.Builds = []string{}
	}
	if t.Grants == nil {
		t.Grants = []iam.Grant{}
	}
	t.Repositories = sortedUnique(t.Repositories)
	t.Paths = sortedUnique(t.Paths)
	t.Builds = sortedUnique(t.Builds)
	for i := range t.Grants {
		g := &t.Grants[i]
		g.User = strings.ToLower(g.User)
		slices.SortFunc(g.Actions, func(a, b iam.Action) int {
			return slices.Index(iam.Actions, a) - slices.Index(iam.Actions, b)
		})
		g.Actions = slices.Compact(g.Actions)
	}
	slices.SortFunc(t.Grants, func(a, b iam.Grant) int { return strings.Compare(grantKey(a), grantKey(b)) })
}

func grantKey(g iam.Grant) string {
	switch {
	case g.Everyone:
		return "e:"
	case g.User != "":
		return "u:" + g.User
	}
	return "g:" + g.Group
}

func sortedUnique(ss []string) []string {
	out := slices.Clone(ss)
	sort.Strings(out)
	return slices.Compact(out)
}

func sameGrants(a, b []iam.Grant) bool {
	x, y := iam.Target{Grants: slices.Clone(a)}, iam.Target{Grants: slices.Clone(b)}
	normalize(&x)
	normalize(&y)
	return grantsEqual(x.Grants, y.Grants)
}

func grantsEqual(a, b []iam.Grant) bool {
	return slices.EqualFunc(a, b, func(x, y iam.Grant) bool {
		return x.User == y.User && x.Group == y.Group && x.Everyone == y.Everyone && slices.Equal(x.Actions, y.Actions)
	})
}
