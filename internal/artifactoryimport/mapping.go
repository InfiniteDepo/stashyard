// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Object kinds, as the plan names them.
const (
	KindRepository = "repository"
	KindUser       = "user"
	KindGroup      = "group"
	KindPermission = "permission"
)

// Note is a setting of an Artifactory object that the import does not carry over, and why. The reason quotes the
// setting's value only for settings that cannot hold a secret (a password, token, key or certificate is never shown).
type Note struct {
	Kind    string
	Object  string // the Artifactory name
	Setting string
	Reason  string
}

// Unmapped is an Artifactory object the import cannot create at all.
type Unmapped struct {
	Kind   string
	Object string
	Reason string
}

// wantRepo is a repository to create or update, with the fields the import manages.
type wantRepo struct {
	source string
	r      repo.Repository
	// managed are the fields Artifactory gave a value for, as JSON paths ("remote.timeout"); only they are compared
	// and set on an existing repository.
	managed []string
}

type wantUser struct {
	source   string
	username string
	email    string
	admin    bool
	// disabled is set for a user Artifactory has disabled (status "disabled"); the import disables such users but
	// never enables one.
	disabled bool
	groups   []string // Artifactory group names
}

type wantGroup struct {
	source      string
	name        string
	description string
	members     []string // Stashyard usernames
}

type wantTarget struct {
	source string
	t      iam.Target
}

// Mapping is the Stashyard configuration an Artifactory snapshot maps to, and what does not map.
type Mapping struct {
	repos    []*wantRepo // locals and remotes, then virtuals in dependency order
	users    []*wantUser
	groups   []*wantGroup
	targets  []*wantTarget
	Unmapped []Unmapped
	Notes    []Note
}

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
func (m *Mapping) leftovers(kind, object string, obj map[string]any, consumed []string) {
	var keys []string
	for k := range obj {
		if !slices.Contains(consumed, k) && !informational[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		m.leftover(kind, object, k, obj[k])
	}
}

func (m *Mapping) leftover(kind, object, key string, v any) {
	if sub, ok := v.(map[string]any); ok {
		keys := make([]string, 0, len(sub))
		for k := range sub {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			m.leftover(kind, object, key+"."+k, sub[k])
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
	m.note(kind, object, key, reason)
}

func (m *Mapping) note(kind, object, setting, reason string) {
	m.Notes = append(m.Notes, Note{Kind: kind, Object: object, Setting: setting, Reason: reason})
}

func (m *Mapping) unmapped(kind, object, reason string) {
	m.Unmapped = append(m.Unmapped, Unmapped{Kind: kind, Object: object, Reason: reason})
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

// Existing is a repository Stashyard has already.
type Existing struct {
	Format  string
	Kind    repo.Kind
	Replica bool
}

// Map maps an Artifactory snapshot to Stashyard objects. existing are the repositories Stashyard has already, by
// name: virtual members and permission targets may name them too, and an Artifactory repository whose name one of
// another format or kind (or a replica) has is not imported.
func Map(snap *Snapshot, existing map[string]Existing) *Mapping {
	m := &Mapping{}
	for _, name := range snap.Missing {
		kind, obj, _ := strings.Cut(name, "/")
		m.unmapped(kind, obj, "listed by Artifactory but not found when read")
	}
	m.mapRepos(snap.Repositories, existing)
	m.mapUsers(snap.Users)
	m.mapGroups(snap.Groups)
	m.mapTargets(snap.Permissions, existing)
	return m
}

func (m *Mapping) mapRepos(items []map[string]any, existing map[string]Existing) {
	byName := map[string]*wantRepo{}
	var virtuals []map[string]any
	for _, obj := range items {
		key := str(obj, "key")
		name := strings.ToLower(key)
		rclass := strings.ToLower(str(obj, "rclass"))
		pt := strings.ToLower(str(obj, "packageType"))
		switch {
		case rclass != "local" && rclass != "remote" && rclass != "virtual":
			m.unmapped(KindRepository, key, fmt.Sprintf("%s repositories have no Stashyard equivalent", nonEmpty(rclass, "unknown")))
			continue
		case packageTypes[pt] == "":
			m.unmapped(KindRepository, key, fmt.Sprintf("package type %q has no Stashyard format", pt))
			continue
		case !repo.ValidName(name) || name == repo.ReservedName:
			m.unmapped(KindRepository, key, "the key is not a valid Stashyard repository name")
			continue
		case byName[name] != nil:
			m.unmapped(KindRepository, key, fmt.Sprintf("its lower-case name %q is taken by %s", name, byName[name].source))
			continue
		}
		if e, ok := existing[name]; ok {
			if e.Format != packageTypes[pt] || string(e.Kind) != rclass {
				m.unmapped(KindRepository, key, fmt.Sprintf("Stashyard has a %s %s repository of this name; Artifactory's is %s %s; left unchanged",
					e.Format, e.Kind, packageTypes[pt], rclass))
				continue
			}
			if e.Replica {
				m.unmapped(KindRepository, key, "a replica in Stashyard (its home site defines it); left unchanged")
				continue
			}
		}
		w := &wantRepo{source: key, r: repo.Repository{Name: name, Format: packageTypes[pt], Kind: repo.Kind(rclass),
			Description: str(obj, "description")}, managed: []string{"description"}}
		if rclass == "virtual" {
			byName[name] = w
			virtuals = append(virtuals, obj)
			continue
		}
		consumed := slices.Concat(commonConsumed)
		switch rclass {
		case "local":
			consumed = append(consumed, localConsumed...)
			m.mapLocal(w, obj, pt)
		case "remote":
			consumed = append(consumed, remoteConsumed...)
			if !m.mapRemote(w, obj) {
				continue
			}
		}
		m.patterns(w, obj)
		m.layout(w, obj)
		m.leftovers(KindRepository, key, obj, consumed)
		byName[name] = w
		m.repos = append(m.repos, w)
	}
	m.mapVirtuals(virtuals, byName, existing)
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (m *Mapping) mapLocal(w *wantRepo, obj map[string]any, pt string) {
	w.r.Local = &repo.LocalConfig{}
	releases, snapshots := boolean(obj, "handleReleases", true), boolean(obj, "handleSnapshots", true)
	_, hasR := obj["handleReleases"]
	_, hasS := obj["handleSnapshots"]
	if w.r.Format == "maven" && (hasR || hasS) {
		w.managed = append(w.managed, "local.versionPolicy")
		switch {
		case releases && !snapshots:
			w.r.Local.VersionPolicy = "releases"
		case snapshots && !releases:
			w.r.Local.VersionPolicy = "snapshots"
		case !releases && !snapshots:
			m.note(KindRepository, w.source, "handleReleases", "accepts neither releases nor snapshots; imported accepting both")
		}
		return
	}
	if !releases || !snapshots {
		m.note(KindRepository, w.source, "handleReleases/handleSnapshots", fmt.Sprintf("a version policy applies to Maven repositories only, not %s", pt))
	}
}

// mapRemote maps a remote's settings; false if it cannot be imported.
func (m *Mapping) mapRemote(w *wantRepo, obj map[string]any) bool {
	raw := str(obj, "url")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		m.unmapped(KindRepository, w.source, "its remote URL is not an absolute http or https URL")
		return false
	}
	if u.User != nil {
		u.User = nil
		m.note(KindRepository, w.source, "url", "credentials in the URL are not imported (value not shown); set remote.username and remote.password in Stashyard")
	}
	rc := &repo.RemoteConfig{URL: u.String(), Offline: boolean(obj, "offline", false)}
	w.managed = append(w.managed, "remote.url", "remote.offline")
	if ms, ok := number(obj, "socketTimeoutMillis"); ok && ms > 0 {
		rc.Timeout = repo.Duration(time.Duration(ms) * time.Millisecond)
		w.managed = append(w.managed, "remote.timeout")
	}
	if s, ok := number(obj, "retrievalCachePeriodSecs"); ok && s > 0 {
		rc.MetadataTTL = repo.Duration(time.Duration(s) * time.Second)
		w.managed = append(w.managed, "remote.metadataTTL")
	}
	if str(obj, "username") != "" || str(obj, "password") != "" {
		m.note(KindRepository, w.source, "username/password",
			"remote credentials are not imported (value not shown); set remote.username and remote.password in Stashyard")
	}
	w.r.Remote = rc
	return true
}

// patterns maps includesPattern and excludesPattern: a remote's become remote.include and remote.exclude; local and
// virtual repositories have no such setting.
func (m *Mapping) patterns(w *wantRepo, obj map[string]any) {
	inc := slices.DeleteFunc(stringList(obj, "includesPattern"), func(s string) bool { return s == "**/*" || s == "**" })
	exc := stringList(obj, "excludesPattern")
	if w.r.Kind != repo.Remote {
		if len(inc) > 0 {
			m.note(KindRepository, w.source, "includesPattern", "include patterns apply to remote repositories only in Stashyard (Artifactory: "+showValue(toAny(inc))+")")
		}
		if len(exc) > 0 {
			m.note(KindRepository, w.source, "excludesPattern", "exclude patterns apply to remote repositories only in Stashyard (Artifactory: "+showValue(toAny(exc))+")")
		}
		return
	}
	valid := func(setting string, ps []string) []string {
		var out []string
		for _, p := range ps {
			if pathmatch.Validate(p) != nil {
				m.note(KindRepository, w.source, setting, "pattern "+strconv.Quote(p)+" is not a Stashyard path pattern")
				continue
			}
			out = append(out, p)
		}
		return out
	}
	w.r.Remote.Include = valid("includesPattern", inc)
	w.r.Remote.Exclude = valid("excludesPattern", exc)
	w.managed = append(w.managed, "remote.include", "remote.exclude")
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// layout reports a custom repository layout: Stashyard formats have fixed layouts. Artifactory's own layouts end in
// -default (maven-2-default, npm-default, simple-default).
func (m *Mapping) layout(w *wantRepo, obj map[string]any) {
	if l := str(obj, "repoLayoutRef"); l != "" && !strings.HasSuffix(l, "-default") {
		m.note(KindRepository, w.source, "repoLayoutRef", "custom layouts have no Stashyard equivalent (Artifactory: "+strconv.Quote(l)+")")
	}
}

// mapVirtuals maps virtual repositories, in an order where each comes after the virtual repositories it contains. A
// member that would make a cycle is left out (and noted).
func (m *Mapping) mapVirtuals(items []map[string]any, byName map[string]*wantRepo, existing map[string]Existing) {
	pending := map[string]map[string]any{}
	for _, obj := range items {
		pending[strings.ToLower(str(obj, "key"))] = obj
	}
	formatOf := func(name string) (string, bool) {
		if w := byName[name]; w != nil {
			return w.r.Format, true
		}
		e, ok := existing[name]
		return e.Format, ok
	}
	const (
		visiting = 1
		visited  = 2
	)
	state := map[string]int{}
	var visit func(name string) bool
	visit = func(name string) bool {
		obj, isVirtual := pending[name]
		if !isVirtual {
			_, ok := formatOf(name)
			return ok
		}
		switch state[name] {
		case visiting:
			return false
		case visited:
			return true
		}
		state[name] = visiting
		w := byName[name]
		key := w.source
		members := []string{}
		for _, mk := range stringList(obj, "repositories") {
			mn := strings.ToLower(mk)
			if _, ok := pending[mn]; ok && !visit(mn) {
				m.note(KindRepository, key, "repositories", fmt.Sprintf("member %q would make a cycle of virtual repositories, so it is left out", mk))
				continue
			}
			f, ok := formatOf(mn)
			switch {
			case !ok:
				m.note(KindRepository, key, "repositories", fmt.Sprintf("member %q is not imported, so it is left out", mk))
				continue
			case f != w.r.Format:
				m.note(KindRepository, key, "repositories", fmt.Sprintf("member %q is a %s repository; Stashyard members share the virtual repository's format (%s)", mk, f, w.r.Format))
				continue
			case mn == name || slices.Contains(members, mn):
				continue
			}
			members = append(members, mn)
		}
		w.r.Virtual = &repo.VirtualConfig{Members: members}
		w.managed = append(w.managed, "virtual.members", "virtual.defaultDeploy")
		if d := str(obj, "defaultDeploymentRepo"); d != "" {
			dn := strings.ToLower(d)
			if dw := byName[dn]; dw != nil && dw.r.Kind == repo.Local && slices.Contains(members, dn) {
				w.r.Virtual.DefaultDeploy = dn
			} else {
				m.note(KindRepository, key, "defaultDeploymentRepo", fmt.Sprintf("%q is not an imported local member, so the virtual repository is read-only", d))
			}
		}
		m.patterns(w, obj)
		m.layout(w, obj)
		m.leftovers(KindRepository, key, obj, slices.Concat(commonConsumed, virtualConsumed))
		m.repos = append(m.repos, w)
		state[name] = visited
		return true
	}
	names := make([]string, 0, len(pending))
	for n := range pending {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		visit(n)
	}
}

func (m *Mapping) mapUsers(items []map[string]any) {
	seen := map[string]string{}
	for _, obj := range items {
		name := str(obj, "name")
		u := strings.ToLower(name)
		switch {
		case u == "anonymous":
			m.unmapped(KindUser, name, "Artifactory's anonymous user; Stashyard gives anonymous access with a repository's anonymousRead")
			continue
		case !usernameRE.MatchString(u):
			m.unmapped(KindUser, name, "the name is not a valid Stashyard username")
			continue
		case seen[u] != "":
			m.unmapped(KindUser, name, fmt.Sprintf("its lower-case name %q is taken by %s", u, seen[u]))
			continue
		}
		seen[u] = name
		w := &wantUser{source: name, username: u, email: str(obj, "email"), admin: boolean(obj, "admin", false),
			groups: stringList(obj, "groups"), disabled: strings.EqualFold(str(obj, "status"), "disabled")}
		if realm := str(obj, "realm"); realm != "" && realm != "internal" {
			m.note(KindUser, name, "realm", fmt.Sprintf("an Artifactory %s user; imported as a local user without a password, to sign in through single sign-on or after a password reset", realm))
		}
		m.leftovers(KindUser, name, obj, []string{"password"})
		if str(obj, "password") != "" {
			m.note(KindUser, name, "password", "passwords are not imported (value not shown)")
		}
		m.users = append(m.users, w)
	}
}

func (m *Mapping) mapGroups(items []map[string]any) {
	seen := map[string]string{}
	users := map[string]string{} // Artifactory name → Stashyard username
	for _, u := range m.users {
		users[u.source] = u.username
		users[strings.ToLower(u.source)] = u.username
	}
	for _, obj := range items {
		src := str(obj, "name")
		name := groupName(src)
		switch {
		case name == "" || name == "new":
			m.unmapped(KindGroup, src, "the name is not a valid Stashyard group name")
			continue
		case seen[name] != "":
			m.unmapped(KindGroup, src, fmt.Sprintf("its Stashyard name %q is taken by %s", name, seen[name]))
			continue
		}
		seen[name] = src
		w := &wantGroup{source: src, name: name, description: str(obj, "description")}
		members := map[string]bool{}
		for _, un := range stringList(obj, "userNames") {
			if u := users[un]; u != "" {
				members[u] = true
			} else if users[strings.ToLower(un)] != "" {
				members[users[strings.ToLower(un)]] = true
			}
		}
		for _, u := range m.users {
			if slices.Contains(u.groups, src) {
				members[u.username] = true
			}
		}
		for u := range members {
			w.members = append(w.members, u)
		}
		sort.Strings(w.members)
		if boolean(obj, "autoJoin", false) {
			m.note(KindGroup, src, "autoJoin", "new users are not added to groups automatically; a grant to everyone gives every signed-in user access")
		}
		if boolean(obj, "adminPrivileges", false) {
			m.note(KindGroup, src, "adminPrivileges", "Stashyard groups cannot make their members admins; make the users admins instead")
		}
		if realm := str(obj, "realm"); realm != "" && realm != "internal" {
			m.note(KindGroup, src, "realm", fmt.Sprintf("an Artifactory %s group; map it to the identity provider's group with externalNames", realm))
		}
		m.leftovers(KindGroup, src, obj, []string{"autoJoin", "adminPrivileges", "realmAttributes"})
		m.groups = append(m.groups, w)
	}
}

// Artifactory permission actions and their Stashyard equivalents.
var actionMap = map[string]iam.Action{
	"read": iam.Read, "write": iam.Deploy, "deploy": iam.Deploy, "annotate": iam.Annotate, "delete": iam.Delete,
	"manage": iam.Manage,
}

func (m *Mapping) mapTargets(items []map[string]any, existing map[string]Existing) {
	users := map[string]string{}
	for _, u := range m.users {
		users[strings.ToLower(u.source)] = u.username
	}
	groups := map[string]string{}
	for _, g := range m.groups {
		groups[g.source] = g.name
	}
	repos := map[string]*wantRepo{}
	for _, w := range m.repos {
		repos[w.r.Name] = w
	}
	seen := map[string]string{}
	for _, obj := range items {
		src := str(obj, "name")
		name := groupName(src)
		if name == "" || name == "new" {
			m.unmapped(KindPermission, src, "the name is not a valid Stashyard permission target name")
			continue
		}
		var parts []*wantTarget
		section, _ := obj["repo"].(map[string]any)
		var repoTarget *wantTarget
		if section != nil {
			t := iam.Target{Name: name}
			for _, rk := range stringList(section, "repositories") {
				switch strings.ToUpper(rk) {
				case "ANY":
					t.Repositories = append(t.Repositories, "*")
				case "ANY LOCAL", "ANY REMOTE":
					kind := repo.Local
					if strings.EqualFold(rk, "ANY REMOTE") {
						kind = repo.Remote
					}
					for _, w := range m.repos {
						if w.r.Kind == kind {
							t.Repositories = append(t.Repositories, w.r.Name)
						}
					}
					m.note(KindPermission, src, "repo.repositories", fmt.Sprintf("%q is expanded to the imported %s repositories; ones created later are not covered", rk, kind))
				default:
					rn := strings.ToLower(rk)
					if _, ok := existing[rn]; repos[rn] == nil && !ok {
						m.note(KindPermission, src, "repo.repositories", fmt.Sprintf("repository %q is not imported, so it is left out", rk))
						continue
					}
					t.Repositories = append(t.Repositories, rn)
				}
			}
			for _, p := range stringList(section, "include-patterns") {
				if p == "**" || p == "**/*" {
					t.Paths = nil
					break
				}
				if pathmatch.Validate(p) != nil {
					m.note(KindPermission, src, "repo.include-patterns", "pattern "+strconv.Quote(p)+" is not a Stashyard path pattern")
					continue
				}
				t.Paths = append(t.Paths, p)
			}
			if ex := stringList(section, "exclude-patterns"); len(ex) > 0 {
				m.note(KindPermission, src, "repo.exclude-patterns", "permission targets have no exclude patterns in Stashyard (Artifactory: "+showValue(toAny(ex))+")")
			}
			t.Grants = m.grants(src, "repo", section, users, groups)
			if len(t.Repositories) > 0 {
				repoTarget = &wantTarget{source: src, t: t}
				parts = append(parts, repoTarget)
			} else {
				m.note(KindPermission, src, "repo", "no repository of it is imported")
			}
		}
		if section, _ := obj["build"].(map[string]any); section != nil {
			var builds []string
			for _, p := range stringList(section, "include-patterns") {
				b := strings.TrimSuffix(p, "/**")
				if p == "**" || p == "**/*" {
					b = "**"
				}
				if strings.Contains(b, "/") {
					m.note(KindPermission, src, "build.include-patterns", "pattern "+strconv.Quote(p)+" does not name builds")
					continue
				}
				builds = append(builds, b)
			}
			if len(builds) == 0 && len(stringList(section, "include-patterns")) == 0 {
				builds = []string{"**"}
			}
			if ex := stringList(section, "exclude-patterns"); len(ex) > 0 {
				m.note(KindPermission, src, "build.exclude-patterns", "permission targets have no exclude patterns in Stashyard (Artifactory: "+showValue(toAny(ex))+")")
			}
			grants := m.grants(src, "build", section, users, groups)
			switch {
			case len(builds) == 0:
			case repoTarget != nil && sameGrants(repoTarget.t.Grants, grants):
				repoTarget.t.Builds = builds
			default:
				bn := name
				if repoTarget != nil {
					bn = name + "-builds"
					m.note(KindPermission, src, "build", fmt.Sprintf("its build grants differ from its repository grants, so they are imported as the permission target %q", bn))
				}
				parts = append(parts, &wantTarget{source: src, t: iam.Target{Name: bn, Builds: builds, Grants: grants}})
			}
		}
		if rb, _ := obj["releaseBundle"].(map[string]any); rb != nil && len(stringList(rb, "repositories")) > 0 {
			m.note(KindPermission, src, "releaseBundle", "release bundles have no Stashyard equivalent")
		}
		var keys []string
		for k := range obj {
			if k != "name" && k != "repo" && k != "build" && k != "releaseBundle" && k != "uri" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			m.leftover(KindPermission, src, k, obj[k])
		}
		if len(parts) == 0 {
			m.unmapped(KindPermission, src, "nothing in it maps to Stashyard repositories or builds")
			continue
		}
		for _, p := range parts {
			if seen[p.t.Name] != "" {
				m.unmapped(KindPermission, src, fmt.Sprintf("its Stashyard name %q is taken by %s", p.t.Name, seen[p.t.Name]))
				continue
			}
			seen[p.t.Name] = src
			normalize(&p.t)
			m.targets = append(m.targets, p)
		}
	}
}

// grants maps a section's actions.users and actions.groups.
func (m *Mapping) grants(src, section string, obj map[string]any, users, groups map[string]string) []iam.Grant {
	actions, _ := obj["actions"].(map[string]any)
	var out []iam.Grant
	add := func(who string, isGroup bool, raw any) {
		list, _ := raw.([]any)
		var acts []iam.Action
		for _, a := range list {
			s, _ := a.(string)
			if act, ok := actionMap[strings.ToLower(s)]; ok {
				if !slices.Contains(acts, act) {
					acts = append(acts, act)
				}
			} else if s != "" {
				m.note(KindPermission, src, section+".actions", fmt.Sprintf("action %q of %s has no Stashyard equivalent", s, who))
			}
		}
		if len(acts) == 0 {
			return
		}
		g := iam.Grant{Actions: acts}
		if isGroup {
			if groups[who] == "" {
				m.note(KindPermission, src, section+".actions.groups", fmt.Sprintf("group %q is not imported, so its grant is left out", who))
				return
			}
			g.Group = groups[who]
		} else {
			switch {
			case strings.EqualFold(who, "anonymous"):
				m.note(KindPermission, src, section+".actions.users", "grants to anonymous are not imported; use the repositories' anonymousRead")
				return
			case users[strings.ToLower(who)] == "":
				m.note(KindPermission, src, section+".actions.users", fmt.Sprintf("user %q is not imported, so their grant is left out", who))
				return
			}
			g.User = users[strings.ToLower(who)]
		}
		out = append(out, g)
	}
	for _, kind := range []string{"users", "groups"} {
		byWho, _ := actions[kind].(map[string]any)
		names := make([]string, 0, len(byWho))
		for n := range byWho {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			add(n, kind == "groups", byWho[n])
		}
	}
	return out
}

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
