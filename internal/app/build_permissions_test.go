// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// TestBuildPermissions is the permission matrix of build names (ADR 0022): each build action is allowed with its
// build action (or manage) on the name and denied without, in addition to the artifact rules, which every user here
// passes. A build whose name the caller may not read answers like a missing one.
func TestBuildPermissions(t *testing.T) {
	u := clusterWith(t, 1, artifactoryOn(nil))[0].url
	createRepo(t, u, `{"name":"dev","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"prod","format":"generic","kind":"local"}`)

	// The migration's default target keeps builds working for every signed-in user.
	var def struct {
		Repositories, Builds []string
		Grants               []struct {
			User, Group string
			Everyone    bool
			Actions     []string
		}
	}
	mustDo(t, 200, "GET", u+"/api/v1/permissions/default-builds", "", admin).json(t, &def)
	if len(def.Repositories) != 0 || !slices.Equal(def.Builds, []string{"**"}) || len(def.Grants) != 1 ||
		!def.Grants[0].Everyone || def.Grants[0].User+def.Grants[0].Group != "" ||
		!slices.Equal(def.Grants[0].Actions, []string{"read", "deploy", "annotate", "delete"}) {
		t.Fatalf("default-builds = %+v", def)
	}

	// Every user may do everything with the artifacts; build-name grants alone differ.
	users := []string{"reader", "deployer", "annotator", "deleter", "manager", "nobody"}
	for _, name := range users {
		mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"`+name+`","password":"`+userPW+`"}`, admin)
	}
	mustDo(t, 201, "POST", u+"/api/v1/groups", `{"name":"team","members":["`+strings.Join(users, `","`)+`"]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"artifacts","repositories":["dev","prod"],
		"grants":[{"group":"team","actions":["manage"]}]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"app-builds","builds":["app-*"],"grants":[
		{"user":"reader","actions":["read"]},{"user":"deployer","actions":["deploy"]},
		{"user":"annotator","actions":["annotate"]},{"user":"deleter","actions":["delete"]},
		{"user":"manager","actions":["manage"]}]}`, admin)
	// A grant on other names gives nothing on these.
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"other-builds","builds":["other-*"],
		"grants":[{"user":"nobody","actions":["manage"]}]}`, admin)
	mustDo(t, 204, "DELETE", u+"/api/v1/permissions/default-builds", "", admin)
	hdr := func(name string) map[string]string {
		return map[string]string{"Authorization": "Basic " + basic(name, userPW)}
	}
	mustDo(t, 201, "PUT", u+"/generic/dev/a.bin", "a", admin)
	mustDo(t, 201, "PUT", u+"/generic/dev/b.bin", "b", admin)
	digest := sum([]byte("a"))
	artifact := `"artifacts":[{"repository":"dev","path":"a.bin"}]`

	// Fresh builds for each check, recorded by an administrator: open ones to add to and close, closed ones to
	// promote and delete.
	n := 0
	build := func(closed bool) string {
		n++
		name := fmt.Sprintf("app-%d", n)
		mustDo(t, 201, "POST", u+"/api/v1/builds", fmt.Sprintf(`{"name":%q,"number":"1","close":%t,%s}`, name,
			closed, artifact), admin)
		return name
	}
	type op struct {
		name   string
		action string // the build action it needs
		run    func(user string) resp
	}
	listed := func(user, name string) bool {
		var l struct{ Builds []struct{ Name string } }
		mustDo(t, 200, "GET", u+"/api/v1/builds?limit=1000", "", hdr(user)).json(t, &l)
		return slices.ContainsFunc(l.Builds, func(b struct{ Name string }) bool { return b.Name == name })
	}
	ops := []op{
		{"record", "deploy", func(user string) resp {
			n++
			return do(t, "POST", u+"/api/v1/builds", strings.NewReader(fmt.Sprintf(`{"name":"app-%d","number":"1",%s}`, n,
				artifact)), hdr(user))
		}},
		{"publish", "deploy", func(user string) resp {
			n++
			return do(t, "PUT", u+"/artifactory/api/build", strings.NewReader(jfrogBuildInfo(fmt.Sprintf("app-%d", n), "1",
				"dev", "a.bin", digest)), withHdr(hdr(user), "Content-Type", "application/json"))
		}},
		{"add", "deploy", func(user string) resp {
			return do(t, "POST", u+"/api/v1/builds/"+build(false)+"/1/artifacts", strings.NewReader(`{"artifacts":[{"repository":"dev","path":"b.bin"}]}`), hdr(user))
		}},
		{"close", "deploy", func(user string) resp {
			return do(t, "POST", u+"/api/v1/builds/"+build(false)+"/1/close", nil, hdr(user))
		}},
		{"promote", "annotate", func(user string) resp {
			return do(t, "POST", u+"/api/v1/builds/"+build(true)+"/1/promote",
				strings.NewReader(`{"target":"prod","status":"staged"}`), hdr(user))
		}},
		{"get", "read", func(user string) resp {
			return do(t, "GET", u+"/api/v1/builds/"+build(true)+"/1", nil, hdr(user))
		}},
		{"list", "read", func(user string) resp {
			if listed(user, build(true)) {
				return resp{code: http.StatusOK}
			}
			return resp{code: http.StatusNotFound}
		}},
		{"delete", "delete", func(user string) resp {
			return do(t, "DELETE", u+"/api/v1/builds/"+build(true)+"/1", nil, hdr(user))
		}},
	}
	grants := map[string]string{"reader": "read", "deployer": "deploy", "annotator": "annotate", "deleter": "delete",
		"manager": "manage"}
	for _, o := range ops {
		for _, user := range users {
			g := grants[user]
			allowed := g == "manage" || g == o.action || (o.action == "read" && g != "")
			r := o.run(user)
			// Allowed: success. Denied: 403 if the caller may read the name, else 404 like a missing build;
			// recording a new build is always 403, before any lookup.
			want := "403"
			switch {
			case allowed:
				want = "2xx"
			case g == "" && o.name != "record" && o.name != "publish":
				want = "404"
			}
			got := fmt.Sprint(r.code)
			if r.code >= 200 && r.code < 300 {
				got = "2xx"
			}
			if got != want {
				t.Errorf("%s as %s = %d %s, want %s", o.name, user, r.code, r.body, want)
			}
		}
	}

	// Hidden equals missing: the same answer, by name, whether the build exists or not.
	hidden := build(true)
	missing := "app-none"
	for _, c := range []struct{ method, path, body string }{
		{"GET", "", ""},
		{"POST", "/artifacts", `{` + artifact + `}`},
		{"POST", "/close", ""},
		{"POST", "/promote", `{"target":"prod","status":"staged"}`},
		{"DELETE", "", ""},
	} {
		a := do(t, c.method, u+"/api/v1/builds/"+hidden+"/1"+c.path, strings.NewReader(c.body), hdr("nobody"))
		b := do(t, c.method, u+"/api/v1/builds/"+missing+"/1"+c.path, strings.NewReader(c.body), hdr("nobody"))
		if a.code != 404 || b.code != 404 || strings.ReplaceAll(string(a.body), hidden, missing) != string(b.body) {
			t.Errorf("%s %s: hidden %d %s, missing %d %s", c.method, c.path, a.code, a.body, b.code, b.body)
		}
	}
	a := mustDo(t, 200, "GET", u+"/api/v1/builds?name="+hidden, "", hdr("nobody"))
	b := mustDo(t, 200, "GET", u+"/api/v1/builds?name="+missing, "", hdr("nobody"))
	if string(a.body) != string(b.body) || !json.Valid(a.body) {
		t.Errorf("list by name: hidden %s, missing %s", a.body, b.body)
	}
	if listed("nobody", hidden) {
		t.Error("a hidden build is listed")
	}

	// A read-only key reads builds but records none; anonymous callers do neither.
	var ro struct{ Secret string }
	mustDo(t, 201, "POST", u+"/api/v1/tokens", `{"name":"ro","readOnly":true}`,
		withHdr(hdr("manager"), "Content-Type", "application/json")).json(t, &ro)
	mustDo(t, 200, "GET", u+"/api/v1/builds/"+hidden+"/1", "", bearerOf(ro.Secret))
	mustDo(t, 403, "POST", u+"/api/v1/builds", `{"name":"app-ro","number":"1",`+artifact+`}`, bearerOf(ro.Secret))
	mustDo(t, 401, "GET", u+"/api/v1/builds/"+hidden+"/1", "", nil)

	// A grant to everyone covers every signed-in user.
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"all-read","builds":["**"],
		"grants":[{"everyone":true,"actions":["read"]}]}`, admin)
	mustDo(t, 200, "GET", u+"/api/v1/builds/"+hidden+"/1", "", hdr("nobody"))
	mustDo(t, 401, "GET", u+"/api/v1/builds/"+hidden+"/1", "", nil)
	var perms struct {
		Builds []struct{ Target, Via string }
	}
	mustDo(t, 200, "GET", u+"/api/v1/users/nobody/permissions", "", admin).json(t, &perms)
	if len(perms.Builds) != 2 || perms.Builds[0].Target != "all-read" || perms.Builds[0].Via != "everyone" ||
		perms.Builds[1].Target != "other-builds" {
		t.Errorf("nobody's build permissions = %+v", perms.Builds)
	}

	// A grant names exactly one subject; a target needs repositories or builds.
	mustDo(t, 400, "POST", u+"/api/v1/permissions", `{"name":"bad","builds":["**"],
		"grants":[{"everyone":true,"user":"reader","actions":["read"]}]}`, admin)
	mustDo(t, 400, "POST", u+"/api/v1/permissions", `{"name":"bad","grants":[]}`, admin)
}
