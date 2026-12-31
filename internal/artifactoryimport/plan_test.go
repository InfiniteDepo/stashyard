// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// run reads the fake Artifactory, plans against st, applies unless dryRun, and returns the plan and its printout.
func run(t *testing.T, art *fakeArtifactory, st *fakeStashyard, dryRun bool, opts Options) (*Plan, string) {
	t.Helper()
	ctx := context.Background()
	snap, err := art.source(t).Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPlan(ctx, st, snap, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !dryRun {
		if err := p.Apply(ctx, st); err != nil {
			var out bytes.Buffer
			p.Print(&out, false)
			t.Fatalf("apply: %v\n%s", err, out.String())
		}
	}
	var out bytes.Buffer
	p.Print(&out, dryRun)
	noSecrets(t, "the output", out.String())
	noSecrets(t, "the requests to Stashyard", strings.Join(st.bodies, "\n"))
	return p, out.String()
}

func find(p *Plan, kind, name string) *Item {
	for _, it := range p.Items {
		if it.Kind == kind && it.Name == name {
			return it
		}
	}
	return nil
}

func wantLines(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(out, l) {
			t.Errorf("output lacks %q:\n%s", l, out)
		}
	}
}

func noSecrets(t *testing.T, where, s string) {
	t.Helper()
	for _, secret := range testSecrets {
		if strings.Contains(s, secret) {
			t.Errorf("%s holds the secret %q", where, secret)
		}
	}
}

// onlyCreates checks that every write was a POST.
func onlyCreates(t *testing.T, st *fakeStashyard) {
	t.Helper()
	for _, w := range st.writes {
		if !strings.HasPrefix(w, "POST ") {
			t.Errorf("a write that is not a create: %s", w)
		}
	}
}

func TestDryRunPlansEveryKindAndChangesNothing(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	p, out := run(t, art, st, true, testOptions)
	if len(st.writes) != 0 {
		t.Errorf("a dry run wrote: %v", st.writes)
	}
	wantLines(t, out,
		// repositories of each kind, several formats
		"create     repository  libs-release-local: maven local",
		"create     repository  libs-snapshot-local: maven local",
		"create     repository  npm-local: npm local",
		"create     repository  docker-local (Artifactory: Docker-Local): docker local",
		"create     repository  team-local: generic local",
		"create     repository  maven-central: maven remote",
		"create     repository  npm-remote: npm remote",
		"create     repository  pypi-remote: pypi remote",
		"create     repository  libs-release: maven virtual",
		"create     repository  npm: npm virtual",
		"create     repository  all-npm: npm virtual",
		"create     user        dana: local user without a password",
		"create     user        fran.example (Artifactory: Fran.Example)",
		"create     group       readers: 2 members",
		"create     group       developers: 1 members",
		"create     group       release-managers (Artifactory: Release Managers): 0 members",
		"create     permission  anything (Artifactory: Anything): 8 repositories, 0 builds, 1 grants",
		"create     permission  any-remote (Artifactory: Any Remote): 3 repositories, 0 builds, 1 grants",
		"create     permission  dev-read: 2 repositories, 0 builds, 2 grants",
		"create     permission  dev-read-builds (Artifactory: dev-read): 0 repositories, 1 builds, 1 grants",
		"create     permission  release-builds: 0 repositories, 1 builds, 1 grants",
		"create     permission  team-deploy: 1 repositories",
		// not imported
		"\nNot imported:\n",
		"  user admin: a user with this name already exists in Stashyard",
		`  user ellis: will be created by SSO/LDAP at first sign-in (Artifactory realm "saml")`,
		`  user gale: not enabled in Artifactory (status "disabled"), so it is not created here`,
		"  user anonymous: Artifactory's anonymous user",
		"  user _internal: the name is not a valid Stashyard username",
		"  repository fed-libs: federated repositories have no Stashyard equivalent",
		"  repository release-bundles: releasebundles repositories have no Stashyard equivalent",
		`  repository bower-remote: package type "bower" has no Stashyard format`,
		"  repository localhost-remote: its URL names this machine (localhost); pass -allow-internal-remotes to import it",
		"  repository corp-npm: its URL names or resolves to a loopback, private or link-local address; pass -allow-internal-remotes",
		`  repository conda-remote: its pattern "**.tar.bz2" is not a Stashyard path pattern`,
		`  permission dev-deploy: its repo section has exclude patterns (["**/internal/**"])`,
		`  permission bad-include: its repo include pattern "**.tgz" has no Stashyard equivalent`,
		`  permission mixed-ref: it names repository "bower-remote", which is not imported`,
		"  permission distribution-only (Artifactory: Distribution only): nothing in it maps",
		// settings not imported
		"repository maven-central: username/password: remote credentials are not imported (value not shown)",
		"repository maven-central: hardFail: no Stashyard equivalent (Artifactory: true)",
		`repository libs-release-local: checksumPolicyType: no Stashyard equivalent (Artifactory: "server-generated-checksums")`,
		"repository Docker-Local: maxUniqueTags: no Stashyard equivalent (Artifactory: 10)",
		`repository npm-remote: proxy: no Stashyard equivalent (Artifactory: "corp-proxy")`,
		"repository pypi-remote: url: credentials in the URL are not imported (value not shown)",
		`repository libs-release: repositories: member "npm-local" is a npm repository`,
		`repository libs-release: repositories: member "gone-local" is not imported`,
		`repository all-npm: defaultDeploymentRepo: "npm-remote" is not an imported local member`,
		`group readers: members: "admin" not imported, so left out`,
		`group developers: members: "ellis" not imported, so left out`,
		"group ops: policyManager: no Stashyard equivalent (Artifactory: true)",
		"permission Anything: repo.actions.users: grants to anonymous are not imported",
		`permission Anything: repo.repositories: "ANY" is expanded to the 8 local and remote repositories this import created`,
		`permission Any Remote: repo.repositories: "ANY REMOTE" is expanded to the 3 remote repositories`,
		`permission dev-read: repo.actions: action "managedXrayMeta" of developers has no Stashyard equivalent`,
		"permission dev-read: repo.actions: in Stashyard the grant to dana also allows read, which Artifactory did not list",
		`permission dev-read: build: its build grants differ from its repository grants, so they are imported as the permission target "dev-read-builds"`,
		"permission release-builds: build.actions: in Stashyard the grant to Release Managers also allows deploy, delete, scan-exception",
		`permission release-builds: build.actions.users: user "ghost" is not imported`,
		"permission Distribution only: releaseBundle: release bundles have no Stashyard equivalent",
		"23 to create, 0 unchanged, 15 not imported;",
		"Dry run: nothing was changed.",
	)
	for _, quiet := range []string{"storeArtifactsLocally", "contentSynchronisation", "pyPIRegistryUrl", "propertySets",
		"repoLayoutRef", "socketTimeoutMillis", "virtualRetrievalCachePeriodSecs", "lastLoggedIn"} {
		if strings.Contains(out, quiet) {
			t.Errorf("a default setting is reported: %s\n%s", quiet, out)
		}
	}
	if err := p.Result(); !errors.Is(err, ErrNotImported) {
		t.Errorf("Result = %v", err)
	}
}

func TestApplyCreatesAndRerunIsNoOp(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	_, out := run(t, art, st, false, testOptions)
	onlyCreates(t, st)
	wantLines(t, out, "created    repository  libs-release-local: maven local", "created    user        dana", "23 created, 0 unchanged")

	sub := func(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }
	if v := sub(st.repos["libs-release-local"], "local")["versionPolicy"]; v != "releases" {
		t.Errorf("libs-release-local versionPolicy %v", v)
	}
	if v := sub(st.repos["libs-snapshot-local"], "local")["versionPolicy"]; v != "snapshots" {
		t.Errorf("libs-snapshot-local versionPolicy %v", v)
	}
	mc := sub(st.repos["maven-central"], "remote")
	if mc["url"] != "https://repo.example.org/maven2" || mc["timeout"] != "20s" || mc["metadataTTL"] != "1h0m0s" {
		t.Errorf("maven-central remote %v", mc)
	}
	if nr := sub(st.repos["npm-remote"], "remote"); !reflect.DeepEqual(nr["exclude"], []any{"**/private-*/**"}) || nr["include"] != nil {
		t.Errorf("npm-remote patterns %v", nr)
	}
	if pr := sub(st.repos["pypi-remote"], "remote"); pr["url"] != "https://pypi.example.org/simple" || pr["offline"] != true {
		t.Errorf("pypi-remote remote %v", pr)
	}
	if v := sub(st.repos["libs-release"], "virtual"); !reflect.DeepEqual(v["members"], []any{"libs-release-local", "maven-central"}) ||
		v["defaultDeploy"] != "libs-release-local" {
		t.Errorf("libs-release virtual %v", v)
	}
	if v := sub(st.repos["all-npm"], "virtual"); !reflect.DeepEqual(v["members"], []any{"npm"}) || v["defaultDeploy"] != nil {
		t.Errorf("all-npm virtual %v", v)
	}
	for _, name := range []string{"fed-libs", "bower-remote", "release-bundles", "localhost-remote", "corp-npm", "conda-remote"} {
		if st.repos[name] != nil {
			t.Errorf("repository %s created", name)
		}
	}
	for _, name := range []string{"anonymous", "_internal", "ellis", "gale"} {
		if st.users[name] != nil {
			t.Errorf("user %s created", name)
		}
	}
	if g := st.groups["readers"]; g == nil || !reflect.DeepEqual(g["members"], []any{"dana", "fran.example"}) {
		t.Errorf("readers %v", g)
	}
	target := func(name string) string {
		t.Helper()
		tg := st.targets[name]
		if tg == nil {
			t.Fatalf("permission target %s not created", name)
		}
		c := map[string]any{}
		for k, v := range tg {
			if k != "createdAt" {
				c[k] = v
			}
		}
		b, _ := json.Marshal(c)
		return string(b)
	}
	for name, want := range map[string]string{
		"anything":        `{"builds":[],"grants":[{"actions":["read"],"group":"readers"}],"name":"anything","paths":[],"repositories":["docker-local","libs-release-local","libs-snapshot-local","maven-central","npm-local","npm-remote","pypi-remote","team-local"]}`,
		"dev-read":        `{"builds":[],"grants":[{"actions":["read","deploy","delete"],"group":"developers"},{"actions":["annotate","deploy"],"user":"dana"}],"name":"dev-read","paths":["@acme/**","com/acme/**"],"repositories":["libs-snapshot-local","npm-local"]}`,
		"dev-read-builds": `{"builds":["acme-app"],"grants":[{"actions":["read","deploy"],"group":"developers"}],"name":"dev-read-builds","paths":[],"repositories":[]}`,
		"any-remote":      `{"builds":[],"grants":[{"actions":["read","deploy"],"group":"readers"}],"name":"any-remote","paths":[],"repositories":["maven-central","npm-remote","pypi-remote"]}`,
		"release-builds":  `{"builds":["**"],"grants":[{"actions":["read","annotate","manage"],"group":"release-managers"}],"name":"release-builds","paths":[],"repositories":[]}`,
		"team-deploy":     `{"builds":[],"grants":[{"actions":["read","deploy"],"group":"developers"}],"name":"team-deploy","paths":[],"repositories":["team-local"]}`,
	} {
		if got := target(name); got != want {
			t.Errorf("target %s:\n got %s\nwant %s", name, got, want)
		}
	}
	if len(st.targets) != 6 {
		t.Errorf("targets %v", st.targets)
	}
	noWiderGrants(t, st)

	// The second run finds everything in place and writes nothing.
	writes := len(st.writes)
	p, out := run(t, art, st, false, testOptions)
	if len(st.writes) != writes {
		t.Errorf("the second run wrote: %v", st.writes[writes:])
	}
	if n := p.Count(); n[Create] != 0 || n[Failed] != 0 || n[Unchanged] != 23 || n[NotImported] != 15 {
		t.Errorf("second run counts %v:\n%s", n, out)
	}
	wantLines(t, out, "0 created, 23 unchanged, 15 not imported")
}

// noWiderGrants checks the targets the import created name only repositories it created, never "*".
func noWiderGrants(t *testing.T, st *fakeStashyard) {
	t.Helper()
	for name, tg := range st.targets {
		if tg["createdAt"] != "2026-12-30T00:00:00Z" {
			continue // seeded by the test
		}
		repos, _ := tg["repositories"].([]any)
		for _, r := range repos {
			// The fake stamps what the import creates; objects seeded by a test have no stamp.
			if r == "*" || st.repos[r.(string)]["createdAt"] != "2026-12-30T00:00:00Z" {
				t.Errorf("target %s names %v, which the import did not create", name, r)
			}
		}
	}
}

func TestExistingObjectsAreLeftAlone(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	// Objects Stashyard has already, under names Artifactory uses, each different from what the import would
	// create. npm-remote has stored credentials for another host.
	st.users["dana"] = map[string]any{"username": "dana", "email": "dana@example.com", "kind": "user", "source": "local",
		"admin": false, "disabled": true}
	st.groups["developers"] = map[string]any{"name": "developers", "description": "ours", "members": []any{}}
	st.repos["npm-remote"] = map[string]any{"name": "npm-remote", "format": "npm", "kind": "remote",
		"remote": map[string]any{"url": "https://npm.other.example.net/", "username": "svc", "passwordSet": true}}
	st.repos["team-local"] = map[string]any{"name": "team-local", "format": "generic", "kind": "local", "description": "not the team's"}
	st.targets["any-remote"] = map[string]any{"name": "any-remote", "repositories": []any{"*"}, "paths": []any{}, "builds": []any{},
		"grants": []any{map[string]any{"group": "ops", "actions": []any{"read"}}}}
	st.targets["dev-read-builds"] = map[string]any{"name": "dev-read-builds", "repositories": []any{}, "paths": []any{},
		"builds": []any{"**"}, "grants": []any{}}
	snapshot := func() map[string]string {
		out := map[string]string{}
		for kind, m := range map[string]map[string]map[string]any{"user": st.users, "group": st.groups, "repo": st.repos, "target": st.targets} {
			for _, n := range []string{"admin", "dana", "developers", "npm-remote", "team-local", "any-remote", "dev-read-builds"} {
				if m[n] != nil {
					b, _ := json.Marshal(m[n])
					out[kind+"/"+n] = string(b)
				}
			}
		}
		return out
	}
	was := snapshot()

	for _, dry := range []bool{true, false} {
		p, out := run(t, art, st, dry, testOptions)
		wantLines(t, out,
			"  user admin: a user with this name already exists in Stashyard",
			"  user dana: a user with this name already exists in Stashyard",
			"  group developers: a group with this name already exists in Stashyard",
			"  repository npm-remote: a repository with this name already exists in Stashyard",
			"  repository team-local: a repository with this name already exists in Stashyard",
			"  permission any-remote (Artifactory: Any Remote): a permission target with this name already exists in Stashyard",
			// what names them is not imported, or leaves them out
			`  permission team-deploy: it names repository "team-local", which Stashyard has but this import did not create`,
			`repository npm: repositories: member "npm-remote" is not imported, so it is left out`,
			`permission dev-read: repo.actions.users: user "dana" is not imported, so their grant is left out`,
			`permission dev-read: repo.actions.groups: group "developers" is not imported, so its grant is left out`,
		)
		if !errors.Is(p.Result(), ErrNotImported) {
			t.Errorf("Result = %v", p.Result())
		}
		if got := snapshot(); !reflect.DeepEqual(got, was) {
			t.Errorf("an existing object changed (dry run %v):\n got %v\nwant %v", dry, got, was)
		}
	}
	onlyCreates(t, st)
	for _, w := range st.bodies {
		if strings.Contains(w, "npm.other.example.net") {
			t.Errorf("the existing remote's URL was sent: %s", w)
		}
	}
	if tg := st.targets["anything"]; tg == nil || slices.Contains(tg["repositories"].([]any), any("npm-remote")) ||
		slices.Contains(tg["repositories"].([]any), any("team-local")) {
		t.Errorf("anything names repositories the import did not create: %v", tg)
	}
	noWiderGrants(t, st)
}

func TestCredentialsNeverFollowAURLChange(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	// Stashyard's maven-central proxies another host with stored credentials; Artifactory's has other credentials
	// for its own host. Neither set goes anywhere.
	st.repos["maven-central"] = map[string]any{"name": "maven-central", "format": "maven", "kind": "remote",
		"remote": map[string]any{"url": "https://maven.other.example.net/", "username": "svc", "passwordSet": true}}
	was, _ := json.Marshal(st.repos["maven-central"])
	_, out := run(t, art, st, false, testOptions)
	wantLines(t, out, "  repository maven-central: a repository with this name already exists in Stashyard")
	if now, _ := json.Marshal(st.repos["maven-central"]); string(now) != string(was) {
		t.Errorf("maven-central changed:\n%s\n%s", was, now)
	}
	onlyCreates(t, st)
	for _, b := range st.bodies {
		if strings.Contains(b, `"username"`) && strings.Contains(b, `"remote"`) || strings.Contains(b, `"password"`) {
			t.Errorf("credentials sent: %s", b)
		}
	}
	// libs-release leaves the not-imported remote out rather than reaching it.
	if v := st.repos["libs-release"]["virtual"].(map[string]any); !reflect.DeepEqual(v["members"], []any{"libs-release-local"}) {
		t.Errorf("libs-release %v", v)
	}
}

func TestIdenticalExistingObjectsAreUnchanged(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	run(t, art, st, false, testOptions)
	// An admin sets a password and remote credentials afterwards, as the docs say to: still the import's objects.
	st.users["dana"]["passwordSet"] = true
	st.repos["maven-central"]["remote"].(map[string]any)["username"] = "svc"
	st.repos["maven-central"]["remote"].(map[string]any)["passwordSet"] = true
	writes := len(st.writes)
	p, _ := run(t, art, st, false, testOptions)
	if len(st.writes) != writes || p.Count()[Unchanged] != 23 {
		t.Errorf("rerun wrote %v; counts %v", st.writes[writes:], p.Count())
	}
}

func TestInternalRemotesNeedTheFlag(t *testing.T) {
	art := newFakeArtifactory(t)
	st := newFakeStashyard()
	p, _ := run(t, art, st, false, testOptions)
	for _, name := range []string{"localhost-remote", "corp-npm"} {
		if it := find(p, KindRepository, name); it == nil || it.Action != NotImported || st.repos[name] != nil {
			t.Errorf("%s: %+v", name, it)
		}
	}
	st = newFakeStashyard()
	p, _ = run(t, art, st, false, Options{LookupHost: testLookup, AllowInternalRemotes: true})
	for _, name := range []string{"localhost-remote", "corp-npm"} {
		if it := find(p, KindRepository, name); it == nil || it.Action != Create || st.repos[name] == nil {
			t.Errorf("%s with the flag: %+v", name, it)
		}
	}

	// Literal addresses, and a name that does not resolve.
	for _, u := range []string{"http://127.0.0.1:8081/", "http://[::1]/", "https://10.1.2.3/", "https://169.254.169.254/",
		"https://[fe80::1]/", "https://100.64.0.1/", "https://0.0.0.0/", "https://[::ffff:192.168.1.1]/", "https://unresolvable.example.org/"} {
		snap := &Snapshot{Repositories: []map[string]any{{"key": "r", "rclass": "remote", "packageType": "npm", "url": u}}}
		p, err := NewPlan(context.Background(), newFakeStashyard(), snap, testOptions)
		if err != nil {
			t.Fatal(err)
		}
		if it := find(p, KindRepository, "r"); it == nil || it.Action != NotImported {
			t.Errorf("%s: %+v", u, it)
		}
	}
}

func TestDisabledAndExternalUsersAreNeverCreatedOrEnabled(t *testing.T) {
	st := newFakeStashyard()
	st.users["ivy"] = map[string]any{"username": "ivy", "email": "ivy@example.com", "kind": "user", "source": "local", "disabled": true}
	snap := &Snapshot{Users: []map[string]any{
		{"name": "ivy", "email": "ivy@example.com", "realm": "internal"},
		{"name": "jo", "email": "jo@example.com", "realm": "internal", "status": "disabled"},
		{"name": "kim", "email": "kim@example.com", "realm": "internal", "status": "locked"},
		{"name": "lee", "email": "lee@example.com", "realm": "ldap"},
		{"name": "max", "email": "max@example.com", "realm": "oidc"},
		{"name": "ned", "email": "ned@example.com", "realm": "crowd"},
		{"name": "ola", "email": "ola@example.com", "realm": "internal", "status": "enabled"},
	}}
	ctx := context.Background()
	p, err := NewPlan(ctx, st, snap, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ivy", "jo", "kim", "lee", "max", "ned"} {
		if it := find(p, KindUser, n); it == nil || it.Action != NotImported {
			t.Errorf("%s: %+v", n, it)
		}
	}
	for _, n := range []string{"lee", "max", "ned"} {
		if it := find(p, KindUser, n); !strings.HasPrefix(it.Detail, "will be created by SSO/LDAP at first sign-in") {
			t.Errorf("%s: %s", n, it.Detail)
		}
	}
	if st.users["ivy"]["disabled"] != true || len(st.users) != 3 || st.users["ola"] == nil {
		t.Errorf("users %v", st.users)
	}
	onlyCreates(t, st)
}

func TestApplyGoesOnAfterAFailure(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	st.failOn = "POST /api/v1/repositories"
	ctx := context.Background()
	snap, err := art.source(t).Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPlan(ctx, st, snap, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(ctx, st); !errors.Is(err, ErrFailed) {
		t.Fatalf("apply = %v", err)
	}
	if !errors.Is(p.Result(), ErrFailed) {
		t.Errorf("Result = %v", p.Result())
	}
	var out bytes.Buffer
	p.Print(&out, false)
	wantLines(t, out.String(), "failed     repository  npm: server returned 400: invalid: refused by the test", ", 11 failed;")
	if st.users["dana"] == nil || st.groups["readers"] == nil {
		t.Error("the objects around the failures were not created")
	}
}

func TestVirtualCycleIsBroken(t *testing.T) {
	snap := &Snapshot{Repositories: []map[string]any{
		{"key": "a", "rclass": "virtual", "packageType": "npm", "repositories": []any{"b"}},
		{"key": "b", "rclass": "virtual", "packageType": "npm", "repositories": []any{"a"}},
	}}
	p, err := NewPlan(context.Background(), newFakeStashyard(), snap, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, it := range p.Items {
		names = append(names, it.Name)
	}
	body := func(n string) any { return find(p, KindRepository, n).body.(map[string]any)["virtual"] }
	if !reflect.DeepEqual(names, []string{"b", "a"}) || !reflect.DeepEqual(body("a"), map[string]any{"members": []any{"b"}}) {
		t.Errorf("order %v; a %v; b %v", names, body("a"), body("b"))
	}
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0].Reason, "cycle") {
		t.Errorf("notes %v", p.Notes)
	}
	if err := p.Result(); err != nil {
		t.Errorf("Result = %v; everything is imported", err)
	}
}

func TestOutputHasNoControlOrFormatCharacters(t *testing.T) {
	snap := &Snapshot{Groups: []map[string]any{{"name": "evil\x1b[31m\u009b\u202egroup", "description": "x"}},
		Users: []map[string]any{{"name": "bad\x1b]0;title\x07"}, {"name": "rtl\u202euser"}}}
	p, err := NewPlan(context.Background(), newFakeStashyard(), snap, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	p.Print(&out, true)
	if strings.ContainsAny(out.String(), "\x1b\x07\u009b\u202e") {
		t.Errorf("control or format characters in the output: %q", out.String())
	}
}

func TestGeneratedNamesDoNotTakeExistingOnes(t *testing.T) {
	st := newFakeStashyard()
	st.targets["t-builds"] = map[string]any{"name": "t-builds", "repositories": []any{}, "paths": []any{}, "builds": []any{"**"},
		"grants": []any{}}
	was, _ := json.Marshal(st.targets["t-builds"])
	snap := &Snapshot{
		Repositories: []map[string]any{{"key": "libs", "rclass": "local", "packageType": "generic"}},
		Users:        []map[string]any{{"name": "pat", "realm": "internal"}},
		Permissions: []map[string]any{{"name": "t",
			"repo": map[string]any{"include-patterns": []any{"**"}, "repositories": []any{"libs"},
				"actions": map[string]any{"users": map[string]any{"pat": []any{"read"}}}},
			"build": map[string]any{"include-patterns": []any{"**"},
				"actions": map[string]any{"users": map[string]any{"pat": []any{"manage"}}}}}},
	}
	ctx := context.Background()
	p, err := NewPlan(ctx, st, snap, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	if it := find(p, KindPermission, "t-builds"); it == nil || it.Action != NotImported {
		t.Errorf("t-builds: %+v", it)
	}
	if it := find(p, KindPermission, "t"); it == nil || it.Action != Create {
		t.Errorf("t: %+v", it)
	}
	if now, _ := json.Marshal(st.targets["t-builds"]); string(now) != string(was) {
		t.Errorf("t-builds changed: %s", now)
	}
}
