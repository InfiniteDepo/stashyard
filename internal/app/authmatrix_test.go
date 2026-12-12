// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
)

// Access classes of the authorization matrix: who may call a route.
const (
	public     = "public"      // anyone, signed in or not
	signedIn   = "signed-in"   // any signed-in user
	repoRead   = "repo-read"   // users who may read the repository
	repoManage = "repo-manage" // users who may manage the repository (admins here)
	adminOnly  = "admin"       // administrators
	// objectScoped routes act on an exception or request, allowed per the repository it belongs to: with an
	// object that does not exist, signed-in users get 403 or 404, never success.
	objectScoped = "object-scoped"
)

// matrixRoute is one row of the matrix: the access class of a route, and the request that exercises it.
type matrixRoute struct {
	class string
	// path overrides the pattern with a concrete path; {name} and {id} are replaced otherwise.
	path string
	// adminPath, if set, is used for the admin's request, for routes that would destroy the fixtures.
	adminPath string
	// note says why a route is checked differently (e.g. public routes that refuse bad credentials).
	note string
}

// routeMatrix lists every route registered outside the format handlers (formats are checked per format below).
// TestAuthMatrix fails when a route is added without a row here.
var routeMatrix = map[string]matrixRoute{
	"GET /healthz":                          {class: public},
	"GET /readyz":                           {class: public},
	"GET /{$}":                              {class: public, path: "/"},
	"GET /ui":                               {class: public},
	"GET /ui/{path...}":                     {class: public, path: "/ui/"},
	"/api/":                                 {class: public, path: "/api/v1/no-such-route"},
	"GET /api/v1/auth/providers":            {class: public},
	"GET /api/v1/auth/oidc/{name}/login":    {class: public, path: "/api/v1/auth/oidc/ghost/login"},
	"GET /api/v1/auth/oidc/{name}/callback": {class: public, path: "/api/v1/auth/oidc/ghost/callback"},
	"GET /api/v1/auth/saml/{name}/login":    {class: public, path: "/api/v1/auth/saml/ghost/login"},
	"GET /api/v1/auth/saml/{name}/metadata": {class: public, path: "/api/v1/auth/saml/ghost/metadata"},
	"POST /api/v1/auth/saml/{name}/acs":     {class: public, path: "/api/v1/auth/saml/ghost/acs"},
	"POST /api/v1/auth/login":               {class: public, note: "answers 401 to wrong credentials by design"},
	"POST /api/v1/auth/ci/token":            {class: public, note: "exchanges a CI identity token; 401 without one by design"},
	"POST /api/v1/auth/logout":              {class: public},

	"GET /api/v1/auth/me":             {class: signedIn},
	"POST /api/v1/auth/password":      {class: signedIn, note: "refuses a wrong current password with 403"},
	"GET /api/v1/tokens":              {class: signedIn},
	"POST /api/v1/tokens":             {class: signedIn},
	"DELETE /api/v1/tokens/{id}":      {class: signedIn},
	"POST /api/v1/tokens/{id}/rotate": {class: signedIn},
	"GET /api/v1/repositories":        {class: public, note: "lists only what the caller may read (checked below)"},
	"GET /api/v1/search":              {class: public, path: "/api/v1/search?q=f.txt", note: "finds only what the caller may read (checked below)"},
	"GET /api/v1/users/{name}/permissions": {class: signedIn, path: "/api/v1/users/{self}/permissions",
		note: "a user's own; others' are checked below"},
	"GET /api/v1/vulnerabilities/advisories/{id}":         {class: signedIn},
	"GET /api/v1/vulnerabilities/packages":                {class: signedIn, path: "/api/v1/vulnerabilities/packages?ecosystem=npm&name=x"},
	"GET /api/v1/vulnerabilities/status":                  {class: signedIn},
	"GET /api/v1/vulnerabilities/exception-requests":      {class: signedIn},
	"GET /api/v1/vulnerabilities/exception-requests/{id}": {class: signedIn},
	"POST /api/v1/vulnerabilities/exception-requests":     {class: signedIn},

	"GET /api/v1/repositories/{name}":                       {class: repoRead},
	"GET /api/v1/repositories/{name}/artifact":              {class: repoRead, path: "/api/v1/repositories/priv/artifact?path=f.txt"},
	"GET /api/v1/repositories/{name}/artifacts":             {class: repoRead},
	"GET /api/v1/repositories/{name}/tree":                  {class: repoRead},
	"GET /api/v1/repositories/{name}/sbom":                  {class: repoRead},
	"GET /api/v1/repositories/{name}/vulnerabilities":       {class: repoRead},
	"GET /api/v1/repositories/{name}/vulnerabilities/check": {class: repoRead, path: "/api/v1/repositories/priv/vulnerabilities/check?path=f.txt"},
	"GET /api/v1/repositories/{name}/cleanup/preview":       {class: repoManage},
	"POST /api/v1/repositories/{name}/cleanup/preview":      {class: repoManage},
	"GET /api/v1/repositories/{name}/cleanup/runs":          {class: repoManage},
	"POST /api/v1/repositories/{name}/cleanup/run":          {class: repoManage},
	"GET /api/v1/repositories/{name}/trash":                 {class: repoManage},
	"DELETE /api/v1/repositories/{name}/trash":              {class: repoManage},
	"DELETE /api/v1/repositories/{name}/trash/{id}":         {class: repoManage},
	"POST /api/v1/repositories/{name}/trash/restore":        {class: repoManage},
	"PUT /api/v1/repositories/{name}/legal-hold":            {class: repoManage, path: "/api/v1/repositories/priv/legal-hold?path=f.txt"},
	"DELETE /api/v1/repositories/{name}/legal-hold":         {class: repoManage, path: "/api/v1/repositories/priv/legal-hold?path=f.txt"},
	"PUT /api/v1/repositories/{name}":                       {class: repoManage},
	"DELETE /api/v1/repositories/{name}":                    {class: repoManage, adminPath: "/api/v1/repositories/scratch"},

	"POST /api/v1/repositories":                                    {class: adminOnly},
	"GET /metrics":                                                 {class: adminOnly, note: "on the main port: the metrics token or an administrator"},
	"GET /api/v1/admin/tokens":                                     {class: adminOnly},
	"GET /api/v1/audit":                                            {class: adminOnly},
	"GET /api/v1/ci-trust":                                         {class: adminOnly},
	"GET /api/v1/ci-trust/{name}":                                  {class: adminOnly},
	"PUT /api/v1/ci-trust/{name}":                                  {class: adminOnly},
	"DELETE /api/v1/ci-trust/{name}":                               {class: adminOnly},
	"GET /api/v1/groups":                                           {class: adminOnly},
	"POST /api/v1/groups":                                          {class: adminOnly},
	"GET /api/v1/groups/{name}":                                    {class: adminOnly},
	"PUT /api/v1/groups/{name}":                                    {class: adminOnly},
	"DELETE /api/v1/groups/{name}":                                 {class: adminOnly},
	"GET /api/v1/permissions":                                      {class: adminOnly},
	"POST /api/v1/permissions":                                     {class: adminOnly},
	"GET /api/v1/permissions/{name}":                               {class: adminOnly},
	"PUT /api/v1/permissions/{name}":                               {class: adminOnly},
	"DELETE /api/v1/permissions/{name}":                            {class: adminOnly},
	"GET /api/v1/users":                                            {class: adminOnly},
	"POST /api/v1/users":                                           {class: adminOnly},
	"GET /api/v1/users/{name}":                                     {class: adminOnly},
	"PATCH /api/v1/users/{name}":                                   {class: adminOnly},
	"DELETE /api/v1/users/{name}":                                  {class: adminOnly},
	"PUT /api/v1/users/{name}/password":                            {class: adminOnly},
	"GET /api/v1/system/info":                                      {class: public, note: "version and formats, for the portal and clients"},
	"GET /api/v1/system/jobs":                                      {class: adminOnly},
	"GET /api/v1/system/nodes":                                     {class: adminOnly},
	"GET /api/v1/system/storage":                                   {class: adminOnly},
	"POST /api/v1/system/apply":                                    {class: adminOnly},
	"POST /api/v1/system/gc":                                       {class: adminOnly},
	"GET /api/v1/vulnerabilities/events":                           {class: adminOnly},
	"GET /api/v1/vulnerabilities/events/summary":                   {class: adminOnly},
	"GET /api/v1/vulnerabilities/exceptions":                       {class: signedIn, note: "lists only exceptions on repositories the caller may read"},
	"GET /api/v1/vulnerabilities/exceptions/{id}":                  {class: objectScoped},
	"POST /api/v1/vulnerabilities/exceptions":                      {class: objectScoped},
	"DELETE /api/v1/vulnerabilities/exceptions/{id}":               {class: objectScoped},
	"POST /api/v1/vulnerabilities/exception-requests/{id}/approve": {class: objectScoped},
	"POST /api/v1/vulnerabilities/exception-requests/{id}/reject":  {class: objectScoped},
	"POST /api/v1/vulnerabilities/import":                          {class: adminOnly},
	"POST /api/v1/vulnerabilities/refresh":                         {class: adminOnly},

	// The generic format registers its own routes (mounted under /generic).
	"GET /{repo}/{path...}":    {class: repoRead, path: "/generic/priv/f.txt"},
	"HEAD /{repo}/{path...}":   {class: repoRead, path: "/generic/priv/f.txt"},
	"PUT /{repo}/{path...}":    {class: repoManage, path: "/generic/priv/new.txt", note: "deploy: the reader may not"},
	"DELETE /{repo}/{path...}": {class: repoManage, path: "/generic/priv/f.txt", adminPath: "/generic/priv/gone.txt", note: "delete: the reader may not"},
}

// registeredRoutes parses the packages that register routes and returns every pattern given to HandleFunc or
// Handle.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, dir := range []string{".", "../api", "../sso", "../server", "../portal", "../formats/generic"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f) //nolint:gosec // G304: the repository's own sources
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(gotoken.NewFileSet(), f, src, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
					return true
				}
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == gotoken.STRING {
					p, _ := strconv.Unquote(lit.Value)
					out = append(out, p)
				}
				return true
			})
		}
	}
	return out
}

// TestAuthMatrix calls every route as an anonymous client, a signed-in user with no grants, a user who may read a
// private repository, and an administrator, and checks each is allowed or refused as its access class says
// (requirements §13, layer 10).
func TestAuthMatrix(t *testing.T) {
	routes := registeredRoutes(t)
	for _, p := range routes {
		if _, ok := routeMatrix[p]; !ok {
			t.Errorf("route %q has no row in routeMatrix", p)
		}
	}
	for p := range routeMatrix {
		if !slices.Contains(routes, p) {
			t.Errorf("routeMatrix row %q matches no registered route", p)
		}
	}

	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"priv","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"scratch","format":"generic","kind":"local"}`)
	mustDo(t, 201, "PUT", a+"/generic/priv/f.txt", "content", admin)
	mustDo(t, 201, "PUT", a+"/generic/priv/gone.txt", "content", admin)
	for _, u := range []string{"reader", "nobody"} {
		mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"`+u+`","password":"`+userPW+`"}`, admin)
	}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"priv-read","repositories":["priv"],
		"grants":[{"user":"reader","actions":["read"]}]}`, admin)
	type role struct {
		name string
		hdr  map[string]string
	}
	anon := role{"anonymous", nil}
	nobody := role{"nobody", map[string]string{"Authorization": "Basic " + basic("nobody", userPW)}}
	reader := role{"reader", map[string]string{"Authorization": "Basic " + basic("reader", userPW)}}
	adm := role{"admin", admin}

	call := func(r role, method, path string) int {
		path = strings.ReplaceAll(path, "{self}", r.name)
		path = strings.ReplaceAll(path, "{name}", "priv")
		path = strings.ReplaceAll(path, "{id}", "999999")
		body := strings.NewReader("{}")
		hdr := map[string]string{"Content-Type": "application/json"}
		for k, v := range r.hdr {
			hdr[k] = v
		}
		return do(t, method, a+path, body, hdr).code
	}
	allowed := func(code int) bool { return code != 401 && code != 403 }

	// Admin requests last: some of them change the fixtures.
	var adminChecks []func()
	for pattern, row := range routeMatrix {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			method, path = "GET", pattern
		}
		if row.path != "" {
			path = row.path
		}
		check := func(r role, wantAllowed bool, p string) {
			code := call(r, method, p)
			switch {
			case row.note != "" && row.class == public && !wantAllowed:
			case wantAllowed && !allowed(code):
				t.Errorf("%s %s as %s: %d, want it allowed", method, p, r.name, code)
			case !wantAllowed && allowed(code):
				t.Errorf("%s %s as %s: %d, want 401 or 403", method, p, r.name, code)
			}
		}
		refused := func(r role, want int) {
			if code := call(r, method, path); code != want {
				t.Errorf("%s %s as %s: %d, want %d", method, path, r.name, code, want)
			}
		}
		switch row.class {
		case public:
			if row.note == "" {
				check(anon, true, path)
			}
		case signedIn:
			refused(anon, 401)
			if !strings.Contains(row.note, "403") {
				check(nobody, true, path)
			}
		case objectScoped:
			refused(anon, 401)
			for _, r := range []role{nobody, reader} {
				if code := call(r, method, path); code < 400 {
					t.Errorf("%s %s as %s: %d, want a refusal", method, path, r.name, code)
				}
			}
		case repoRead:
			refused(anon, 401)
			refused(nobody, 403)
			check(reader, true, path)
		case repoManage:
			refused(anon, 401)
			refused(nobody, 403)
			refused(reader, 403)
		case adminOnly:
			refused(anon, 401)
			refused(nobody, 403)
			refused(reader, 403)
		default:
			t.Fatalf("route %q: unknown class %q", pattern, row.class)
		}
		if row.class == repoManage || row.class == adminOnly || row.class == objectScoped {
			p := path
			if row.adminPath != "" {
				p = row.adminPath
			}
			adminChecks = append(adminChecks, func() { check(adm, true, p) })
		}
	}
	// Listings show anonymous clients and users without a grant nothing of the private repository.
	for _, r := range []role{anon, nobody} {
		for _, p := range []string{"/api/v1/repositories", "/api/v1/search?q=f.txt"} {
			if b := do(t, "GET", a+p, nil, r.hdr).body; strings.Contains(string(b), "priv") {
				t.Errorf("GET %s as %s shows the private repository: %s", p, r.name, b)
			}
		}
	}
	if b := do(t, "GET", a+"/api/v1/search?q=f.txt", nil, reader.hdr).body; !strings.Contains(string(b), "f.txt") {
		t.Errorf("search as reader does not find f.txt: %s", b)
	}
	// Someone else's permissions are for administrators (and the user themselves, checked above).
	if code := call(nobody, "GET", "/api/v1/users/reader/permissions"); code != 403 {
		t.Errorf("another user's permissions as nobody: %d, want 403", code)
	}
	for _, c := range adminChecks {
		c()
	}

	// Every format: a private repository refuses anonymous clients and users without a grant, and serves a reader
	// (404 for content that does not exist is fine; 401 and 403 are not).
	for _, f := range format.All() {
		name := "m-" + f.Name()
		r := do(t, "POST", a+"/api/v1/repositories", strings.NewReader(`{"name":"`+name+`","format":"`+f.Name()+`","kind":"local"}`), admin)
		if r.code != 201 {
			t.Errorf("create a %s repository: %d %s", f.Name(), r.code, r.body)
			continue
		}
		mustDo(t, 200, "PUT", a+"/api/v1/permissions/priv-read", `{"name":"priv-read","repositories":["priv","`+name+`"],
			"grants":[{"user":"reader","actions":["read"]}]}`, admin)
		rp, ok := formatReadPaths[f.Name()]
		if !ok {
			t.Errorf("format %s has no row in formatReadPaths", f.Name())
			continue
		}
		path := strings.ReplaceAll(rp, "{r}", name)
		if code := call(anon, "GET", path); code != 401 {
			t.Errorf("%s: anonymous GET %s = %d, want 401", f.Name(), path, code)
		}
		if code := call(nobody, "GET", path); code != 403 && code != 404 {
			t.Errorf("%s: GET %s without a grant = %d, want 403 or 404", f.Name(), path, code)
		}
		if code := call(reader, "GET", path); !allowed(code) {
			t.Errorf("%s: GET %s as a reader = %d", f.Name(), path, code)
		}
	}
}

// formatReadPaths is a read request per format on repository {r}.
var formatReadPaths = map[string]string{
	"ansible":     "/ansible/{r}/api/v3/collections/corp/tools/",
	"apk":         "/apk/{r}/v3.20/main/x86_64/APKINDEX.tar.gz",
	"apt":         "/apt/{r}/key.gpg",
	"cargo":       "/cargo/{r}/index/config.json",
	"cocoapods":   "/cocoapods/{r}/CocoaPods-version.yml",
	"composer":    "/composer/{r}/packages.json",
	"conan":       "/conan/{r}/v2/conans/search?q=x",
	"conda":       "/conda/{r}/linux-64/repodata.json",
	"cran":        "/cran/{r}/src/contrib/PACKAGES",
	"docker":      "/v2/{r}/app/tags/list",
	"generic":     "/generic/{r}/f.txt",
	"gitlfs":      "/gitlfs/{r}/objects/0000000000000000000000000000000000000000000000000000000000000000",
	"go":          "/go/{r}/example.org/mine/@v/list",
	"helm":        "/helm/{r}/index.yaml",
	"huggingface": "/huggingface/{r}/api/models/corp/bert-tiny/revision/main",
	"maven":       "/maven/{r}/org/example/lib/maven-metadata.xml",
	"npm":         "/npm/{r}/my-lib",
	"nuget":       "/nuget/{r}/v3/index.json",
	"pub":         "/pub/{r}/api/packages/hello",
	"pypi":        "/pypi/{r}/simple/my-lib/",
	"rpm":         "/rpm/{r}/repodata/repomd.xml",
	"rubygems":    "/rubygems/{r}/versions",
	"swift":       "/swift/{r}/mona/linkedlist",
	"terraform":   "/terraform/v1/modules/{r}__acme/app/aws/versions",
	"vagrant":     "/vagrant/{r}/api/v2/box/corp/web",
}
