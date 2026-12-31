// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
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

// Note is a setting of an imported Artifactory object that the import does not carry over, and why. The reason
// quotes the setting's value only for settings that cannot hold a secret (a password, token, key or certificate is
// never shown).
type Note struct {
	Kind    string
	Object  string // the Artifactory name
	Setting string
	Reason  string
}

// Options change what an import accepts.
type Options struct {
	// AllowInternalRemotes imports remote repositories whose URL names or resolves to a loopback, private or
	// link-local address. Without it they are not imported.
	AllowInternalRemotes bool
	// LookupHost resolves a remote's host name for that check; nil uses the system resolver.
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
}

// wantRepo is a repository to create, with the fields the import sets.
type wantRepo struct {
	source string
	r      repo.Repository
	// managed are the fields Artifactory gave a value for, as JSON paths ("remote.timeout"). An existing repository
	// counts as already imported when they (and its format and kind) match.
	managed []string
}

type wantUser struct {
	source   string
	username string
	email    string
	admin    bool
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

// imported is a repository this import created or found already imported.
type imported struct {
	kind   repo.Kind
	format string
}

// builder maps Artifactory objects and plans each one against what Stashyard has, in dependency order: users,
// groups, repositories (virtual ones after their members), permission targets. What a later kind may name is only
// what an earlier one imported: created now, or found already imported unchanged.
type builder struct {
	ctx  context.Context
	plan *Plan
	st   *state
	opts Options

	users  map[string]string // Artifactory name, lower case → Stashyard username, of imported users
	groups map[string]string // Artifactory name → Stashyard name, of imported groups
	repos  map[string]imported
	// userGroups are the groups each Artifactory user (lower case) lists.
	userGroups map[string][]string
}

func (b *builder) note(kind, object, setting, reason string) {
	b.plan.Notes = append(b.plan.Notes, Note{Kind: kind, Object: object, Setting: setting, Reason: reason})
}

// notImported adds an object that is not imported, and why. name is the Stashyard name if there is one, else the
// Artifactory name.
func (b *builder) notImported(kind, name, source, reason string) {
	it := item(kind, name, source)
	it.Action, it.Detail = NotImported, reason
	b.plan.Items = append(b.plan.Items, it)
}

// add adds a planned item and reports whether the object is imported: created, or already in place.
func (b *builder) add(it *Item) bool {
	b.plan.Items = append(b.plan.Items, it)
	return it.Action == Create || it.Action == Unchanged
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (b *builder) mapUsers(items []map[string]any) {
	seen := map[string]string{}
	for _, obj := range items {
		name := str(obj, "name")
		u := strings.ToLower(name)
		b.userGroups[u] = stringList(obj, "groups")
		realm := str(obj, "realm")
		status, hasStatus := obj["status"]
		switch {
		case u == "anonymous":
			b.notImported(KindUser, name, "", "Artifactory's anonymous user; Stashyard gives anonymous access with a repository's anonymousRead")
			continue
		case !usernameRE.MatchString(u):
			b.notImported(KindUser, name, "", "the name is not a valid Stashyard username")
			continue
		case seen[u] != "":
			b.notImported(KindUser, u, name, fmt.Sprintf("its lower-case name is taken by %s", seen[u]))
			continue
		case realm != "" && !strings.EqualFold(realm, "internal"):
			b.notImported(KindUser, u, name, fmt.Sprintf("will be created by SSO/LDAP at first sign-in (Artifactory realm %q)", realm))
			continue
		case hasStatus && status != "enabled":
			// Stashyard creates users enabled; one Artifactory does not show as enabled is left out rather than
			// enabled here.
			b.notImported(KindUser, u, name, fmt.Sprintf("not enabled in Artifactory (status %s), so it is not created here",
				nonEmpty(showValue(status), "unknown")))
			continue
		}
		seen[u] = name
		w := &wantUser{source: name, username: u, email: str(obj, "email"), admin: boolean(obj, "admin", false)}
		b.leftovers(KindUser, name, obj, []string{"password"})
		if str(obj, "password") != "" {
			b.note(KindUser, name, "password", "passwords are not imported (value not shown)")
		}
		if b.add(planUser(w, b.st)) {
			b.users[u] = u
		}
	}
}

func (b *builder) mapGroups(items []map[string]any) {
	seen := map[string]string{}
	for _, obj := range items {
		src := str(obj, "name")
		name := groupName(src)
		switch {
		case name == "" || name == "new":
			b.notImported(KindGroup, src, "", "the name is not a valid Stashyard group name")
			continue
		case seen[name] != "":
			b.notImported(KindGroup, name, src, fmt.Sprintf("its Stashyard name is taken by %s", seen[name]))
			continue
		}
		seen[name] = src
		w := &wantGroup{source: src, name: name, description: str(obj, "description"), members: []string{}}
		candidates := map[string]string{} // lower case → as Artifactory wrote it
		for _, un := range stringList(obj, "userNames") {
			candidates[strings.ToLower(un)] = un
		}
		for u, gs := range b.userGroups {
			if _, ok := candidates[u]; !ok && slices.Contains(gs, src) {
				candidates[u] = u
			}
		}
		var left []string
		for u, as := range candidates {
			if b.users[u] != "" {
				w.members = append(w.members, b.users[u])
			} else {
				left = append(left, strconv.Quote(as))
			}
		}
		sort.Strings(w.members)
		if len(left) > 0 {
			sort.Strings(left)
			b.note(KindGroup, src, "members", fmt.Sprintf("%s not imported, so left out", strings.Join(left, ", ")))
		}
		if boolean(obj, "autoJoin", false) {
			b.note(KindGroup, src, "autoJoin", "new users are not added to groups automatically; a grant to everyone gives every signed-in user access")
		}
		if boolean(obj, "adminPrivileges", false) {
			b.note(KindGroup, src, "adminPrivileges", "Stashyard groups cannot make their members admins; make the users admins instead")
		}
		if realm := str(obj, "realm"); realm != "" && realm != "internal" {
			b.note(KindGroup, src, "realm", fmt.Sprintf("an Artifactory %s group; map it to the identity provider's group with externalNames", realm))
		}
		b.leftovers(KindGroup, src, obj, []string{"autoJoin", "adminPrivileges", "realmAttributes"})
		if b.add(planGroup(w, b.st)) {
			b.groups[src] = name
		}
	}
}

func (b *builder) mapRepos(items []map[string]any) {
	taken := map[string]string{}
	var virtuals []*wantRepo
	objs := map[*wantRepo]map[string]any{}
	for _, obj := range items {
		key := str(obj, "key")
		name := strings.ToLower(key)
		rclass := strings.ToLower(str(obj, "rclass"))
		pt := strings.ToLower(str(obj, "packageType"))
		switch {
		case rclass != "local" && rclass != "remote" && rclass != "virtual":
			b.notImported(KindRepository, key, "", fmt.Sprintf("%s repositories have no Stashyard equivalent", nonEmpty(rclass, "unknown")))
			continue
		case packageTypes[pt] == "":
			b.notImported(KindRepository, key, "", fmt.Sprintf("package type %q has no Stashyard format", pt))
			continue
		case !repo.ValidName(name) || name == repo.ReservedName:
			b.notImported(KindRepository, key, "", "the key is not a valid Stashyard repository name")
			continue
		case taken[name] != "":
			b.notImported(KindRepository, name, key, fmt.Sprintf("its lower-case name is taken by %s", taken[name]))
			continue
		}
		taken[name] = key
		w := &wantRepo{source: key, r: repo.Repository{Name: name, Format: packageTypes[pt], Kind: repo.Kind(rclass),
			Description: str(obj, "description")}, managed: []string{"description"}}
		if rclass == "virtual" {
			virtuals = append(virtuals, w)
			objs[w] = obj
			continue
		}
		consumed := slices.Clone(commonConsumed)
		switch rclass {
		case "local":
			consumed = append(consumed, localConsumed...)
			b.mapLocal(w, obj, pt)
		case "remote":
			consumed = append(consumed, remoteConsumed...)
			if reason := b.mapRemote(w, obj); reason != "" {
				b.notImported(KindRepository, name, key, reason)
				continue
			}
		}
		if reason := b.patterns(w, obj); reason != "" {
			b.notImported(KindRepository, name, key, reason)
			continue
		}
		b.layout(w, obj)
		b.leftovers(KindRepository, key, obj, consumed)
		if b.add(planRepo(w, b.st)) {
			b.repos[name] = imported{kind: w.r.Kind, format: w.r.Format}
		}
	}
	b.mapVirtuals(virtuals, objs)
}

func (b *builder) mapLocal(w *wantRepo, obj map[string]any, pt string) {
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
			b.note(KindRepository, w.source, "handleReleases", "accepts neither releases nor snapshots; imported accepting both")
		}
		return
	}
	if !releases || !snapshots {
		b.note(KindRepository, w.source, "handleReleases/handleSnapshots", fmt.Sprintf("a version policy applies to Maven repositories only, not %s", pt))
	}
}

// refused are ranges besides loopback, private and link-local that reach no public host (as internal/remote
// refuses them): shared address space, "this network", benchmarking, class E, and the IPv6 ranges embedding IPv4.
var refused = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32")}

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	for _, p := range refused {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// internalReason says why a remote's host is not imported without AllowInternalRemotes, or "".
func (b *builder) internalReason(host string) string {
	const suffix = "; pass -allow-internal-remotes to import it"
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return "its URL names this machine (localhost)" + suffix
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(h); err == nil {
		addrs = []netip.Addr{a}
	} else {
		lookup := b.opts.LookupHost
		if lookup == nil {
			lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			}
		}
		ctx, cancel := context.WithTimeout(b.ctx, 10*time.Second)
		addrs, err = lookup(ctx, h)
		cancel()
		if err != nil || len(addrs) == 0 {
			return "its host could not be resolved to check that it is not an internal address" + suffix
		}
	}
	for _, a := range addrs {
		if !public(a) {
			return "its URL names or resolves to a loopback, private or link-local address" + suffix
		}
	}
	return ""
}

// mapRemote maps a remote's settings; a reason if it cannot be imported.
func (b *builder) mapRemote(w *wantRepo, obj map[string]any) string {
	u, err := url.Parse(str(obj, "url"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "its remote URL is not an absolute http or https URL"
	}
	if !b.opts.AllowInternalRemotes {
		if reason := b.internalReason(u.Hostname()); reason != "" {
			return reason
		}
	}
	if u.User != nil {
		u.User = nil
		b.note(KindRepository, w.source, "url", "credentials in the URL are not imported (value not shown); set remote.username and remote.password in Stashyard")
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
		b.note(KindRepository, w.source, "username/password",
			"remote credentials are not imported (value not shown); set remote.username and remote.password in Stashyard")
	}
	w.r.Remote = rc
	return ""
}

// patterns maps includesPattern and excludesPattern: a remote's become remote.include and remote.exclude, and a
// pattern Stashyard cannot express means the remote is not imported (dropping it would fetch more); local and
// virtual repositories have no such setting.
func (b *builder) patterns(w *wantRepo, obj map[string]any) string {
	inc := slices.DeleteFunc(stringList(obj, "includesPattern"), func(s string) bool { return s == "**/*" || s == "**" })
	exc := stringList(obj, "excludesPattern")
	if w.r.Kind != repo.Remote {
		if len(inc) > 0 {
			b.note(KindRepository, w.source, "includesPattern", "include patterns apply to remote repositories only in Stashyard (Artifactory: "+showValue(toAny(inc))+")")
		}
		if len(exc) > 0 {
			b.note(KindRepository, w.source, "excludesPattern", "exclude patterns apply to remote repositories only in Stashyard (Artifactory: "+showValue(toAny(exc))+")")
		}
		return ""
	}
	for _, p := range slices.Concat(inc, exc) {
		if pathmatch.Validate(p) != nil {
			return "its pattern " + strconv.Quote(p) + " is not a Stashyard path pattern"
		}
	}
	w.r.Remote.Include, w.r.Remote.Exclude = inc, exc
	w.managed = append(w.managed, "remote.include", "remote.exclude")
	return ""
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
func (b *builder) layout(w *wantRepo, obj map[string]any) {
	if l := str(obj, "repoLayoutRef"); l != "" && !strings.HasSuffix(l, "-default") {
		b.note(KindRepository, w.source, "repoLayoutRef", "custom layouts have no Stashyard equivalent (Artifactory: "+strconv.Quote(l)+")")
	}
}

// mapVirtuals maps and plans virtual repositories, each after the virtual repositories it contains. Members are
// only repositories this import created or found already imported; others, and members that would make a cycle,
// are left out (and noted).
func (b *builder) mapVirtuals(ws []*wantRepo, objs map[*wantRepo]map[string]any) {
	pending := map[string]*wantRepo{}
	for _, w := range ws {
		pending[w.r.Name] = w
	}
	const (
		visiting = 1
		visited  = 2
	)
	state := map[string]int{}
	var visit func(name string) bool
	visit = func(name string) bool {
		w, isVirtual := pending[name]
		if !isVirtual {
			return true
		}
		switch state[name] {
		case visiting:
			return false
		case visited:
			return true
		}
		state[name] = visiting
		defer func() { state[name] = visited }()
		obj := objs[w]
		members := []string{}
		for _, mk := range stringList(obj, "repositories") {
			mn := strings.ToLower(mk)
			if !visit(mn) {
				b.note(KindRepository, w.source, "repositories", fmt.Sprintf("member %q would make a cycle of virtual repositories, so it is left out", mk))
				continue
			}
			m, ok := b.repos[mn]
			switch {
			case !ok:
				b.note(KindRepository, w.source, "repositories", fmt.Sprintf("member %q is not imported, so it is left out", mk))
				continue
			case m.format != w.r.Format:
				b.note(KindRepository, w.source, "repositories", fmt.Sprintf("member %q is a %s repository; Stashyard members share the virtual repository's format (%s)", mk, m.format, w.r.Format))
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
			if b.repos[dn].kind == repo.Local && slices.Contains(members, dn) {
				w.r.Virtual.DefaultDeploy = dn
			} else {
				b.note(KindRepository, w.source, "defaultDeploymentRepo", fmt.Sprintf("%q is not an imported local member, so the virtual repository is read-only", d))
			}
		}
		_ = b.patterns(w, obj) // notes only: virtual repositories have no patterns
		b.layout(w, obj)
		b.leftovers(KindRepository, w.source, obj, slices.Concat(commonConsumed, virtualConsumed))
		if b.add(planRepo(w, b.st)) {
			b.repos[name] = imported{kind: repo.Virtual, format: w.r.Format}
		}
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

// Artifactory permission actions and their Stashyard equivalents.
var actionMap = map[string]iam.Action{
	"read": iam.Read, "write": iam.Deploy, "deploy": iam.Deploy, "annotate": iam.Annotate, "delete": iam.Delete,
	"manage": iam.Manage,
}

func (b *builder) mapTargets(items []map[string]any) {
	seen := map[string]string{}
	for _, obj := range items {
		src := str(obj, "name")
		name := groupName(src)
		if name == "" || name == "new" {
			b.notImported(KindPermission, src, "", "the name is not a valid Stashyard permission target name")
			continue
		}
		parts, reason := b.mapTarget(src, name, obj)
		if reason != "" {
			b.notImported(KindPermission, name, src, reason)
			continue
		}
		for _, p := range parts {
			if seen[p.t.Name] != "" {
				b.notImported(KindPermission, p.t.Name, src, fmt.Sprintf("its Stashyard name is taken by %s", seen[p.t.Name]))
				continue
			}
			seen[p.t.Name] = src
			normalize(&p.t)
			b.add(planTarget(p, b.st))
		}
	}
}

// sectionPatterns reads the include patterns of a permission target's section (repo or build), refusing what would
// grant more than Artifactory does: any exclude pattern, no include pattern, one that does not translate. An empty
// result means everything.
func sectionPatterns(section string, obj map[string]any, translate func(string) (string, bool)) ([]string, string) {
	if ex := stringList(obj, "exclude-patterns"); len(ex) > 0 {
		return nil, fmt.Sprintf("its %s section has exclude patterns (%s), which Stashyard permission targets cannot express", section, showValue(toAny(ex)))
	}
	inc := stringList(obj, "include-patterns")
	if len(inc) == 0 {
		return nil, fmt.Sprintf("its %s section has no include patterns", section)
	}
	var out []string
	for _, p := range inc {
		t, ok := translate(p)
		if !ok {
			return nil, fmt.Sprintf("its %s include pattern %q has no Stashyard equivalent", section, p)
		}
		if t == "" {
			return []string{}, ""
		}
		out = append(out, t)
	}
	return out, ""
}

var anyKinds = map[string][]repo.Kind{"": {repo.Local, repo.Remote}, "LOCAL": {repo.Local}, "REMOTE": {repo.Remote}}

// mapTarget maps one permission target: one Stashyard target, or two when its build grants differ from its
// repository grants. A reason means it is not imported.
func (b *builder) mapTarget(src, name string, obj map[string]any) ([]*wantTarget, string) {
	var parts []*wantTarget
	var repoTarget *wantTarget
	if section, _ := obj["repo"].(map[string]any); section != nil && (len(stringList(section, "repositories")) > 0 || section["actions"] != nil) {
		paths, reason := sectionPatterns("repo", section, func(p string) (string, bool) {
			if p == "**" || p == "**/*" {
				return "", true
			}
			return p, pathmatch.Validate(p) == nil
		})
		if reason != "" {
			return nil, reason
		}
		t := iam.Target{Name: name, Paths: paths}
		for _, rk := range stringList(section, "repositories") {
			up := strings.Join(strings.Fields(strings.ToUpper(rk)), " ")
			if first, rest, _ := strings.Cut(up, " "); first == "ANY" || first == "ALL" {
				kinds, ok := anyKinds[rest]
				if !ok {
					return nil, fmt.Sprintf("its repository %q has no Stashyard equivalent", rk)
				}
				var names []string
				for rn, r := range b.repos {
					if slices.Contains(kinds, r.kind) {
						names = append(names, rn)
					}
				}
				sort.Strings(names)
				t.Repositories = append(t.Repositories, names...)
				b.note(KindPermission, src, "repo.repositories", fmt.Sprintf("%q is expanded to the %d %s repositories this import created or found already imported; repositories created later are not covered",
					rk, len(names), map[string]string{"": "local and remote", "LOCAL": "local", "REMOTE": "remote"}[rest]))
				continue
			}
			rn := strings.ToLower(rk)
			if r, ok := b.repos[rn]; ok && r.kind != repo.Virtual {
				t.Repositories = append(t.Repositories, rn)
				continue
			}
			if b.st.repos[rn] != nil {
				return nil, fmt.Sprintf("it names repository %q, which Stashyard has but this import did not create", rk)
			}
			return nil, fmt.Sprintf("it names repository %q, which is not imported", rk)
		}
		if len(t.Repositories) == 0 {
			return nil, "none of its repositories is imported"
		}
		t.Grants = b.grants(src, "repo", section)
		repoTarget = &wantTarget{source: src, t: t}
		parts = append(parts, repoTarget)
	}
	if section, _ := obj["build"].(map[string]any); section != nil && section["actions"] != nil {
		builds, reason := sectionPatterns("build", section, func(p string) (string, bool) {
			if p == "**" || p == "**/*" {
				return "**", true
			}
			n := strings.TrimSuffix(p, "/**")
			return n, n != "" && !strings.Contains(n, "/") && !strings.Contains(n, "**")
		})
		if reason != "" {
			return nil, reason
		}
		if len(builds) == 0 {
			builds = []string{"**"}
		}
		grants := b.grants(src, "build", section)
		if repoTarget != nil && sameGrants(repoTarget.t.Grants, grants) {
			repoTarget.t.Builds = builds
		} else {
			bn := name
			if repoTarget != nil {
				bn = name + "-builds"
				b.note(KindPermission, src, "build", fmt.Sprintf("its build grants differ from its repository grants, so they are imported as the permission target %q", bn))
			}
			parts = append(parts, &wantTarget{source: src, t: iam.Target{Name: bn, Builds: builds, Grants: grants}})
		}
	}
	if rb, _ := obj["releaseBundle"].(map[string]any); rb != nil && len(stringList(rb, "repositories")) > 0 {
		b.note(KindPermission, src, "releaseBundle", "release bundles have no Stashyard equivalent")
	}
	var keys []string
	for k := range obj {
		if k != "name" && k != "repo" && k != "build" && k != "releaseBundle" && k != "uri" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.leftover(KindPermission, src, k, obj[k])
	}
	if len(parts) == 0 {
		return nil, "nothing in it maps to Stashyard repositories or builds"
	}
	return parts, ""
}

// grants maps a section's actions.users and actions.groups. Grants to users and groups this import did not create
// (or find already imported) are left out, which grants less. Where Stashyard's actions imply more than Artifactory
// listed (manage implies every action, every action implies read), a note says so.
func (b *builder) grants(src, section string, obj map[string]any) []iam.Grant {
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
				b.note(KindPermission, src, section+".actions", fmt.Sprintf("action %q of %s has no Stashyard equivalent, so it is left out", s, who))
			}
		}
		if len(acts) == 0 {
			return
		}
		g := iam.Grant{Actions: acts}
		if isGroup {
			if b.groups[who] == "" {
				b.note(KindPermission, src, section+".actions.groups", fmt.Sprintf("group %q is not imported, so its grant is left out", who))
				return
			}
			g.Group = b.groups[who]
		} else {
			u := b.users[strings.ToLower(who)]
			switch {
			case strings.EqualFold(who, "anonymous"):
				b.note(KindPermission, src, section+".actions.users", "grants to anonymous are not imported; use the repositories' anonymousRead")
				return
			case u == "":
				b.note(KindPermission, src, section+".actions.users", fmt.Sprintf("user %q is not imported, so their grant is left out", who))
				return
			}
			g.User = u
		}
		implied := []iam.Action{iam.Read}
		if slices.Contains(acts, iam.Manage) {
			implied = iam.Actions
		}
		var extra []string
		for _, a := range implied {
			if !slices.Contains(acts, a) {
				extra = append(extra, string(a))
			}
		}
		if len(extra) > 0 {
			b.note(KindPermission, src, section+".actions", fmt.Sprintf("in Stashyard the grant to %s also allows %s, which Artifactory did not list (manage implies every action; every action implies read)",
				who, strings.Join(extra, ", ")))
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
