// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/format"
)

// Access classes of the authorization matrix: who may call a route.
const (
	public     = "public"      // anyone, signed in or not
	signedIn   = "signed-in"   // any signed-in user
	repoRead   = "repo-read"   // users who may read the repository
	repoDeploy = "repo-deploy" // users who may deploy to the repository
	repoManage = "repo-manage" // users who may manage (or delete in) the repository: admins here
	adminOnly  = "admin"       // administrators
	// objectScoped routes act on a real exception or exception request on the private repository, allowed per
	// that repository: readable rows serve users who may read it; the others need scan-exception (admins here).
	objectScoped = "object-scoped"
	// scimOnly routes serve SCIM clients with a SCIM token only: every other credential, the administrator's
	// included, is refused with 401 (the SCIM token's side is checked in TestSCIMAuthMatrix).
	scimOnly = "scim"
	// replicationOnly routes serve peer sites with a replication key only: every other credential, the
	// administrator's included, is refused with 401 (the key's side is checked in TestReplicationAuthMatrix).
	replicationOnly = "replication"
	// apiKeyOnly routes take API keys only: a password, a session or the bootstrap token is refused with 401, and
	// any user's key is let in, its permissions deciding what it sees (the MCP endpoint, checked in mcp_test.go).
	apiKeyOnly = "api-key"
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
	// body is the request body; "{}" if empty.
	body string
	// readable marks object-scoped routes that users who may read the repository may call.
	readable bool
}

// routeMatrix lists every route registered outside the format handlers (formats are checked per format below).
// TestAuthMatrix fails when a route is added without a row here.
var routeMatrix = map[string]matrixRoute{
	"GET /healthz":      {class: public},
	"GET /readyz":       {class: public},
	"GET /{$}":          {class: public, path: "/"},
	"GET /ui":           {class: public},
	"GET /ui/{path...}": {class: public, path: "/ui/"},
	"/api/":             {class: public, path: "/api/v1/no-such-route"},
	// The Artifactory-compatible API: off in this cluster, so the generic 404; with it on, its own authentication
	// and leak tests (artifactory_test.go) cover it.
	"/artifactory/":                           {class: public, path: "/artifactory/api/system/ping"},
	"/artifactory":                            {class: public},
	"GET /api/v1/auth/providers":              {class: public},
	"GET /api/v1/auth/oidc/{name}/login":      {class: public, path: "/api/v1/auth/oidc/ghost/login"},
	"GET /api/v1/auth/oidc/{name}/callback":   {class: public, path: "/api/v1/auth/oidc/ghost/callback"},
	"GET /api/v1/auth/saml/{name}/login":      {class: public, path: "/api/v1/auth/saml/ghost/login"},
	"GET /api/v1/auth/github/{name}/login":    {class: public, path: "/api/v1/auth/github/ghost/login"},
	"GET /api/v1/auth/github/{name}/callback": {class: public, path: "/api/v1/auth/github/ghost/callback"},
	"GET /api/v1/auth/saml/{name}/metadata":   {class: public, path: "/api/v1/auth/saml/ghost/metadata"},
	"POST /api/v1/auth/saml/{name}/acs":       {class: public, path: "/api/v1/auth/saml/ghost/acs"},
	"POST /api/v1/auth/login":                 {class: public, note: "answers 401 to wrong credentials by design"},
	"POST /api/v1/auth/ci/token":              {class: public, note: "exchanges a CI identity token; 401 without one by design"},
	"POST /api/v1/auth/logout":                {class: public},

	"GET /api/v1/auth/me":             {class: signedIn},
	"POST /api/v1/auth/password":      {class: signedIn, note: "refuses a wrong current password with 403"},
	"GET /api/v1/tokens":              {class: signedIn, note: "a service account's keys for its owner group (checked below)"},
	"POST /api/v1/tokens":             {class: signedIn, note: "a service account's keys for its owner group (checked below)"},
	"DELETE /api/v1/tokens/{id}":      {class: signedIn, note: "a service account's keys for its owner group (checked below)"},
	"POST /api/v1/tokens/{id}/rotate": {class: signedIn, note: "a service account's keys for its owner group (checked below)"},
	"GET /api/v1/repositories":        {class: public, note: "lists only what the caller may read (checked below), reduced as in TestRepositoryViews"},
	"GET /api/v1/search":              {class: public, path: "/api/v1/search?q=f.txt", note: "finds only what the caller may read (checked below)"},
	"GET /api/v1/users/{name}/permissions": {class: signedIn, path: "/api/v1/users/{self}/permissions",
		note: "a user's own; others' are checked below"},
	"GET /api/v1/vulnerabilities/advisories/{id}":    {class: signedIn},
	"GET /api/v1/vulnerabilities/packages":           {class: signedIn, path: "/api/v1/vulnerabilities/packages?ecosystem=npm&name=x"},
	"GET /api/v1/vulnerabilities/status":             {class: signedIn},
	"GET /api/v1/vulnerabilities/exception-requests": {class: signedIn},
	"GET /api/v1/vulnerabilities/exception-requests/{id}": {class: objectScoped, readable: true,
		path: "/api/v1/vulnerabilities/exception-requests/{req1}"},
	"POST /api/v1/vulnerabilities/exception-requests": {class: signedIn},

	"GET /api/v1/builds":                 {class: public, note: "lists only builds the caller may read (checked below)"},
	"POST /api/v1/builds":                {class: signedIn, note: "deploy on each artifact named (checked in TestBuilds)"},
	"GET /api/v1/builds/{name}/{number}": {class: repoRead, path: "/api/v1/builds/app/1"},
	"POST /api/v1/builds/{name}/{number}/artifacts": {class: repoDeploy, path: "/api/v1/builds/app/2/artifacts",
		note: "the build's creator, an administrator, or a user who may deploy every artifact it holds"},
	"POST /api/v1/builds/{name}/{number}/close": {class: repoDeploy, path: "/api/v1/builds/app/2/close",
		note: "the build's creator, an administrator, or a user who may deploy every artifact it holds"},
	"POST /api/v1/builds/{name}/{number}/promote": {class: repoManage, path: "/api/v1/builds/app/1/promote",
		body: `{"target":"scratch","status":"staged"}`, note: "deploy on the target, which only the admin has"},
	"DELETE /api/v1/builds/{name}/{number}": {class: repoManage, path: "/api/v1/builds/app/1", adminPath: "/api/v1/builds/app/3",
		note: "manage on each artifact"},

	"GET /api/v1/repositories/{name}": {class: repoRead,
		note: "the full configuration needs manage on all of it; others get a reduced view (TestRepositoryViews)"},
	"GET /api/v1/repositories/{name}/artifact":              {class: repoRead, path: "/api/v1/repositories/priv/artifact?path=f.txt"},
	"GET /api/v1/repositories/{name}/artifacts":             {class: repoRead},
	"GET /api/v1/repositories/{name}/tree":                  {class: repoRead},
	"GET /api/v1/repositories/{name}/snippets":              {class: repoRead, path: "/api/v1/repositories/priv/snippets?origin=https://registry.example.org"},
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
	"GET /api/v1/repositories/{name}/properties":            {class: repoRead},
	"PUT /api/v1/repositories/{name}/properties": {class: repoManage, path: "/api/v1/repositories/priv/properties?path=f.txt",
		body: `{"properties":{"k":"v"}}`, note: "needs annotate, which only admins hold here; TestArtifactProperties checks the grant"},
	"PATCH /api/v1/repositories/{name}/properties": {class: repoManage, path: "/api/v1/repositories/priv/properties?path=f.txt",
		body: `{"set":{"k":"v"}}`, note: "needs annotate, which only admins hold here; TestArtifactProperties checks the grant"},
	"GET /api/v1/repositories/{name}/exports":                  {class: repoManage},
	"POST /api/v1/repositories/{name}/exports/retry":           {class: repoManage},
	"GET /api/v1/repositories/{name}/webhooks":                 {class: repoManage},
	"POST /api/v1/repositories/{name}/webhooks":                {class: repoManage},
	"GET /api/v1/repositories/{name}/webhooks/{id}":            {class: repoManage},
	"PUT /api/v1/repositories/{name}/webhooks/{id}":            {class: repoManage},
	"DELETE /api/v1/repositories/{name}/webhooks/{id}":         {class: repoManage},
	"GET /api/v1/repositories/{name}/webhooks/{id}/deliveries": {class: repoManage},
	"POST /api/v1/repositories/{name}/webhooks/{id}/deliveries/{delivery}/redeliver": {class: repoManage,
		path: "/api/v1/repositories/priv/webhooks/999999/deliveries/999999/redeliver"},
	"GET /api/v1/repositories/{name}/usage":                 {class: repoRead},
	"PUT /api/v1/repositories/{name}/legal-hold":            {class: repoManage, path: "/api/v1/repositories/priv/legal-hold?path=f.txt"},
	"DELETE /api/v1/repositories/{name}/legal-hold":         {class: repoManage, path: "/api/v1/repositories/priv/legal-hold?path=f.txt"},
	"GET /api/v1/repositories/{name}/releases":              {class: repoRead},
	"POST /api/v1/repositories/{name}/releases":             {class: repoManage},
	"GET /api/v1/repositories/{name}/releases/{release}":    {class: repoRead, path: "/api/v1/repositories/priv/releases/1.0"},
	"DELETE /api/v1/repositories/{name}/releases/{release}": {class: repoManage, path: "/api/v1/repositories/priv/releases/1.0"},
	"PUT /api/v1/repositories/{name}":                       {class: repoManage},
	"DELETE /api/v1/repositories/{name}":                    {class: repoManage, adminPath: "/api/v1/repositories/scratch"},

	"POST /api/v1/repositories":            {class: adminOnly},
	"GET /metrics":                         {class: adminOnly, note: "on the main port: the metrics token or an administrator"},
	"GET /api/v1/admin/tokens":             {class: adminOnly},
	"GET /api/v1/audit":                    {class: adminOnly},
	"GET /api/v1/webhooks":                 {class: adminOnly},
	"POST /api/v1/webhooks":                {class: adminOnly},
	"GET /api/v1/webhooks/{id}":            {class: adminOnly},
	"PUT /api/v1/webhooks/{id}":            {class: adminOnly},
	"DELETE /api/v1/webhooks/{id}":         {class: adminOnly},
	"GET /api/v1/webhooks/{id}/deliveries": {class: adminOnly},
	"POST /api/v1/webhooks/{id}/deliveries/{delivery}/redeliver": {class: adminOnly,
		path: "/api/v1/webhooks/999999/deliveries/999999/redeliver"},
	"GET /api/v1/ci-trust":                       {class: adminOnly},
	"GET /api/v1/ci-trust/{name}":                {class: adminOnly},
	"PUT /api/v1/ci-trust/{name}":                {class: adminOnly},
	"DELETE /api/v1/ci-trust/{name}":             {class: adminOnly},
	"GET /api/v1/groups":                         {class: adminOnly},
	"POST /api/v1/groups":                        {class: adminOnly},
	"GET /api/v1/groups/{name}":                  {class: adminOnly},
	"PUT /api/v1/groups/{name}":                  {class: adminOnly},
	"DELETE /api/v1/groups/{name}":               {class: adminOnly},
	"GET /api/v1/permissions":                    {class: adminOnly},
	"POST /api/v1/permissions":                   {class: adminOnly},
	"GET /api/v1/permissions/{name}":             {class: adminOnly},
	"PUT /api/v1/permissions/{name}":             {class: adminOnly},
	"DELETE /api/v1/permissions/{name}":          {class: adminOnly},
	"GET /api/v1/users":                          {class: adminOnly},
	"POST /api/v1/users":                         {class: adminOnly},
	"GET /api/v1/users/{name}":                   {class: adminOnly},
	"PATCH /api/v1/users/{name}":                 {class: adminOnly},
	"DELETE /api/v1/users/{name}":                {class: adminOnly},
	"PUT /api/v1/users/{name}/password":          {class: adminOnly},
	"GET /api/v1/system/info":                    {class: public, note: "version and formats, for the portal and clients"},
	"GET /api/v1/formats/{name}":                 {class: public, path: "/api/v1/formats/generic", note: "how the portal uploads, per format"},
	"GET /api/v1/system/jobs":                    {class: adminOnly},
	"GET /api/v1/system/nodes":                   {class: adminOnly},
	"GET /api/v1/system/storage":                 {class: adminOnly},
	"POST /api/v1/system/apply":                  {class: adminOnly},
	"POST /api/v1/system/gc":                     {class: adminOnly},
	"GET /api/v1/system/settings":                {class: adminOnly},
	"GET /api/v1/build-retention/preview":        {class: adminOnly},
	"POST /api/v1/build-retention/preview":       {class: adminOnly},
	"GET /api/v1/build-retention/runs":           {class: adminOnly},
	"PUT /api/v1/system/settings/{key}":          {class: adminOnly, path: "/api/v1/system/settings/tokenPolicy"},
	"DELETE /api/v1/system/settings/{key}":       {class: adminOnly, path: "/api/v1/system/settings/tokenPolicy"},
	"GET /api/v1/vulnerabilities/events":         {class: adminOnly},
	"GET /api/v1/vulnerabilities/events/summary": {class: adminOnly},
	"GET /api/v1/vulnerabilities/exceptions":     {class: signedIn, note: "lists only exceptions on repositories the caller may read"},
	"GET /api/v1/vulnerabilities/exceptions/{id}": {class: objectScoped, readable: true,
		path: "/api/v1/vulnerabilities/exceptions/{exc1}"},
	"POST /api/v1/vulnerabilities/exceptions": {class: objectScoped, body: "{exception}"},
	"DELETE /api/v1/vulnerabilities/exceptions/{id}": {class: objectScoped,
		path: "/api/v1/vulnerabilities/exceptions/{exc1}", adminPath: "/api/v1/vulnerabilities/exceptions/{exc2}"},
	"POST /api/v1/vulnerabilities/exception-requests/{id}/approve": {class: objectScoped,
		path: "/api/v1/vulnerabilities/exception-requests/{req1}/approve", note: "the reader made the request"},
	"POST /api/v1/vulnerabilities/exception-requests/{id}/reject": {class: objectScoped,
		path: "/api/v1/vulnerabilities/exception-requests/{req2}/reject", note: "the reader made the request"},
	"POST /api/v1/vulnerabilities/import":  {class: adminOnly},
	"POST /api/v1/vulnerabilities/refresh": {class: adminOnly},
	"GET /api/v1/scim/tokens":              {class: adminOnly},
	"POST /api/v1/scim/tokens":             {class: adminOnly, body: `{"provider":"ghost"}`, note: "400: no such provider"},
	"POST /api/v1/scim/tokens/{id}/rotate": {class: adminOnly},
	"DELETE /api/v1/scim/tokens/{id}":      {class: adminOnly},
	"PUT /api/v1/groups/{name}/scim":       {class: adminOnly, body: `{"provider":"ghost","displayName":"x"}`},
	"DELETE /api/v1/groups/{name}/scim":    {class: adminOnly},

	"GET /scim/v2/ServiceProviderConfig": {class: scimOnly},
	"GET /scim/v2/ResourceTypes":         {class: scimOnly},
	"GET /scim/v2/ResourceTypes/{id}":    {class: scimOnly, path: "/scim/v2/ResourceTypes/User"},
	"GET /scim/v2/Schemas":               {class: scimOnly},
	"GET /scim/v2/Schemas/{id}":          {class: scimOnly, path: "/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:User"},
	"GET /scim/v2/Users":                 {class: scimOnly},
	"POST /scim/v2/Users":                {class: scimOnly, body: `{"userName":"matrix-new@example.com"}`},
	"GET /scim/v2/Users/{id}":            {class: scimOnly},
	"PUT /scim/v2/Users/{id}":            {class: scimOnly, body: `{"userName":"matrix@example.com"}`},
	"PATCH /scim/v2/Users/{id}":          {class: scimOnly, body: `{"Operations":[{"op":"replace","path":"active","value":false}]}`},
	"DELETE /scim/v2/Users/{id}":         {class: scimOnly},
	"GET /scim/v2/Groups":                {class: scimOnly},
	"POST /scim/v2/Groups":               {class: scimOnly, body: `{"displayName":"Matrix New"}`},
	"GET /scim/v2/Groups/{id}":           {class: scimOnly},
	"PUT /scim/v2/Groups/{id}":           {class: scimOnly, body: `{"displayName":"Matrix"}`},
	"PATCH /scim/v2/Groups/{id}":         {class: scimOnly, body: `{"Operations":[{"op":"replace","path":"displayName","value":"Matrix"}]}`},
	"DELETE /scim/v2/Groups/{id}":        {class: scimOnly},
	"/scim/":                             {class: scimOnly, path: "/scim/v2/Bulk"},

	"GET /api/v1/replication/status":                        {class: adminOnly},
	"GET /api/v1/replication/peers":                         {class: adminOnly},
	"POST /api/v1/replication/peers":                        {class: adminOnly, body: `{"name":"matrix-peer"}`},
	"GET /api/v1/replication/peers/{name}":                  {class: adminOnly},
	"DELETE /api/v1/replication/peers/{name}":               {class: adminOnly},
	"GET /api/v1/replication/peers/{name}/keys":             {class: adminOnly},
	"POST /api/v1/replication/peers/{name}/keys":            {class: adminOnly},
	"DELETE /api/v1/replication/peers/{name}/keys/{id}":     {class: adminOnly},
	"PUT /api/v1/replication/peers/{name}":                  {class: adminOnly, body: `{"description":"matrix"}`},
	"POST /api/v1/replication/peers/{name}/link-key":        {class: adminOnly},
	"POST /api/v1/replication/peers/{name}/link-key/finish": {class: adminOnly},
	"GET /api/v1/replication/replicas":                      {class: adminOnly},
	"GET /api/v1/replication/replicas/{name}":               {class: adminOnly},
	"POST /api/v1/replication/replicas/{name}/{action}":     {class: adminOnly},
	"POST /api/v1/replication/replicas/{name}/promote":      {class: adminOnly},
	"GET /api/v1/replication/homes":                         {class: adminOnly},
	"GET /api/v1/replication/homes/{name}":                  {class: adminOnly},
	"POST /api/v1/replication/homes/{name}/fence":           {class: adminOnly},
	"POST /api/v1/replication/homes/{name}/unfence":         {class: adminOnly, body: `{"force":true}`},
	"POST /api/v1/replication/homes/{name}/demote":          {class: adminOnly, body: `{"peer":"ghost"}`},
	"GET /api/v1/replication/divergence":                    {class: adminOnly},
	"GET /api/v1/replication/divergence/{id}":               {class: adminOnly},
	"POST /api/v1/replication/divergence/{id}/resolve":      {class: adminOnly, body: `{"resolution":"discard"}`},

	"GET /api/replication/v1/info":                         {class: replicationOnly},
	"GET /api/replication/v1/repositories":                 {class: replicationOnly},
	"GET /api/replication/v1/repositories/{name}":          {class: replicationOnly},
	"GET /api/replication/v1/repositories/{name}/feed":     {class: replicationOnly},
	"GET /api/replication/v1/repositories/{name}/snapshot": {class: replicationOnly},
	"GET /api/replication/v1/repositories/{name}/record": {class: replicationOnly,
		path: "/api/replication/v1/repositories/{name}/record?path=f.txt&uid={uid}"},
	"GET /api/replication/v1/repositories/{name}/signing": {class: replicationOnly,
		path: "/api/replication/v1/repositories/{name}/signing?uid={uid}"},
	"GET /api/replication/v1/repositories/{name}/blobs/{digest}": {class: replicationOnly,
		path: "/api/replication/v1/repositories/{name}/blobs/{digest}?uid={uid}"},
	"/api/replication/": {class: replicationOnly, path: "/api/replication/v1/no-such-route"},

	// The MCP endpoint, on in this cluster: what each key sees is checked in TestMCP and TestMCPKeys (mcp_test.go).
	"POST /mcp": {class: apiKeyOnly, body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},

	// The generic format registers its own routes (mounted under /generic).
	"GET /{repo}/{path...}":    {class: repoRead, path: "/generic/priv/f.txt"},
	"HEAD /{repo}/{path...}":   {class: repoRead, path: "/generic/priv/f.txt"},
	"PUT /{repo}/{path...}":    {class: repoDeploy, path: "/generic/priv/new.txt"},
	"DELETE /{repo}/{path...}": {class: repoManage, path: "/generic/priv/f.txt", adminPath: "/generic/priv/gone.txt", note: "delete: the deployer may not"},
}

// mountFile is the one file allowed to register routes with a computed pattern: format.Mount, whose formats are
// checked per format below.
const mountFile = "internal/format/format.go"

// registeredRoutes parses every non-test Go file under internal/ and cmd/ and returns each pattern given to
// HandleFunc or Handle. A pattern that is not a string literal fails the test (outside format.Mount): the matrix
// could not see it.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, root := range []string{"..", "../../cmd"} {
		err := filepath.WalkDir(root, func(f string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(f, ".go") || strings.HasSuffix(f, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(f) //nolint:gosec // G304: the repository's own sources
			if err != nil {
				return err
			}
			fset := gotoken.NewFileSet()
			file, err := parser.ParseFile(fset, f, src, 0)
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(filepath.Clean(filepath.Join("internal/app", f)))
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
					return true
				}
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == gotoken.STRING {
					p, _ := strconv.Unquote(lit.Value)
					out = append(out, p)
				} else if rel != mountFile {
					t.Errorf("%s: a route pattern that is not a string literal: add it to the matrix by hand and "+
						"allow it here", fset.Position(call.Pos()))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

var pathParam = regexp.MustCompile(`\{[^}]*\}`)

// openapiOperations returns "METHOD /api/v1/..." for every operation in api/openapi.yaml, with path parameters
// written as {}.
func openapiOperations(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	for p, ops := range doc.Paths {
		if !strings.HasPrefix(p, "/api/v1/") {
			continue
		}
		for m := range ops {
			switch m {
			case "get", "put", "post", "delete", "patch", "head":
				out = append(out, strings.ToUpper(m)+" "+pathParam.ReplaceAllString(p, "{}"))
			}
		}
	}
	return out
}

// TestOpenAPISync checks that api/openapi.yaml documents every /api/v1 route registered under internal/ and cmd/,
// and documents nothing that is not registered (a GET route also serves HEAD).
func TestOpenAPISync(t *testing.T) {
	registered := map[string]bool{}
	for _, p := range registeredRoutes(t) {
		method, path, ok := strings.Cut(p, " ")
		if !ok || !strings.HasPrefix(path, "/api/v1/") {
			continue
		}
		op := method + " " + pathParam.ReplaceAllString(path, "{}")
		registered[op] = true
		if method == "GET" {
			registered["HEAD "+pathParam.ReplaceAllString(path, "{}")] = true
		}
	}
	documented := map[string]bool{}
	for _, op := range openapiOperations(t) {
		documented[op] = true
		if !registered[op] {
			t.Errorf("openapi.yaml documents %q, which no handler registers", op)
		}
	}
	for op := range registered {
		if !documented[op] && !strings.HasPrefix(op, "HEAD ") {
			t.Errorf("route %q is not documented in api/openapi.yaml", op)
		}
	}
	if len(documented) == 0 {
		t.Fatal("no operations read from api/openapi.yaml")
	}
}

// TestAuthMatrix calls every route as an anonymous client, a signed-in user with no grants, a user who may read a
// private repository, a user who may read and deploy to it, and an administrator, and checks each is allowed or
// refused as its access class says (requirements §13, layer 10).
func TestAuthMatrix(t *testing.T) {
	routes := registeredRoutes(t)
	for _, p := range routes {
		if _, ok := routeMatrix[p]; !ok {
			t.Errorf("route %q has no row in routeMatrix", p)
		}
	}
	documented := map[string]bool{}
	for p := range routeMatrix {
		if !slices.Contains(routes, p) {
			t.Errorf("routeMatrix row %q matches no registered route", p)
		}
		documented[pathParam.ReplaceAllString(p, "{}")] = true
	}
	for _, op := range openapiOperations(t) {
		if !documented[op] {
			t.Errorf("openapi.yaml operation %q has no row in routeMatrix", op)
		}
	}

	nd := clusterWith(t, 1, mcpOn)[0]
	a := nd.url
	createRepo(t, a, `{"name":"priv","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"scratch","format":"generic","kind":"local"}`)
	mustDo(t, 201, "PUT", a+"/generic/priv/f.txt", "content", admin)
	mustDo(t, 201, "PUT", a+"/generic/priv/gone.txt", "content", admin)
	// Builds of priv/f.txt: 1 and 3 closed, 2 open.
	for _, n := range []string{"1", "2", "3"} {
		mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"app","number":"`+n+`","close":`+strconv.FormatBool(n != "2")+
			`,"artifacts":[{"repository":"priv","path":"f.txt"}]}`, admin)
	}
	for _, u := range []string{"reader", "deployer", "nobody"} {
		mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"`+u+`","password":"`+userPW+`"}`, admin)
	}
	quickPasswords(t, nd, "reader", "deployer", "nobody")
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"priv-read","repositories":["priv"],
		"grants":[{"user":"reader","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"priv-deploy","repositories":["priv"],
		"grants":[{"user":"deployer","actions":["read","deploy"]}]}`, admin)
	type role struct {
		name string
		hdr  map[string]string
	}
	anon := role{"anonymous", nil}
	nobody := role{"nobody", map[string]string{"Authorization": "Basic " + basic("nobody", userPW)}}
	reader := role{"reader", map[string]string{"Authorization": "Basic " + basic("reader", userPW)}}
	deployer := role{"deployer", map[string]string{"Authorization": "Basic " + basic("deployer", userPW)}}
	adm := role{"admin", admin}
	// The same users with API keys, for the routes that take them only.
	keyed := func(r role) role {
		return role{r.name + "'s key", map[string]string{"Authorization": "Bearer " + apiKey(t, a, r.name),
			"Accept": "application/json, text/event-stream"}}
	}
	nobodyKey, readerKey := keyed(nobody), keyed(reader)

	// Real objects for the object-scoped routes: two exceptions on priv, and two requests the reader made.
	exp := time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	exception := `{"repository":"priv","package":"pkg:npm/lodash","versions":"<4.17.21","advisories":["GHSA-35jh-r3h4-6jhm"],
		"reason":"authorization matrix","expiresAt":"` + exp + `"}`
	ids := map[string]string{}
	for _, k := range []string{"exc1", "exc2", "req1", "req2"} {
		var obj struct{ ID int64 }
		if strings.HasPrefix(k, "exc") {
			mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exceptions", exception, admin).json(t, &obj)
		} else {
			mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exception-requests", exception, reader.hdr).json(t, &obj)
		}
		ids["{"+k+"}"] = strconv.FormatInt(obj.ID, 10)
	}

	call := func(r role, method, path, body string) int {
		path = strings.ReplaceAll(path, "{self}", r.name)
		path = strings.ReplaceAll(path, "{name}", "priv")
		for k, v := range ids {
			path = strings.ReplaceAll(path, k, v)
		}
		path = strings.ReplaceAll(path, "{id}", "999999")
		switch body {
		case "":
			body = "{}"
		case "{exception}":
			body = exception
		}
		hdr := map[string]string{"Content-Type": "application/json"}
		for k, v := range r.hdr {
			hdr[k] = v
		}
		return do(t, method, a+path, strings.NewReader(body), hdr).code
	}
	// allowed: neither refused nor broken (a 404 for content that does not exist is fine).
	allowed := func(code int) bool { return code != 401 && code != 403 && code < 500 }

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
		check := func(r role, p string) {
			if code := call(r, method, p, row.body); !allowed(code) {
				t.Errorf("%s %s as %s: %d, want it allowed", method, p, r.name, code)
			}
		}
		succeeds := func(r role, p string) {
			if code := call(r, method, p, row.body); code < 200 || code > 299 {
				t.Errorf("%s %s as %s: %d, want 2xx", method, p, r.name, code)
			}
		}
		refused := func(r role, want int) {
			if code := call(r, method, path, row.body); code != want {
				t.Errorf("%s %s as %s: %d, want %d", method, path, r.name, code, want)
			}
		}
		adminPath := path
		if row.adminPath != "" {
			adminPath = row.adminPath
		}
		switch row.class {
		case public:
			if row.note == "" {
				check(anon, path)
			}
		case signedIn:
			refused(anon, 401)
			if !strings.Contains(row.note, "403") {
				check(nobody, path)
			}
		case objectScoped:
			refused(anon, 401)
			refused(nobody, 403)
			for _, r := range []role{reader, deployer} {
				if row.readable {
					succeeds(r, path)
				} else {
					refused(r, 403)
				}
			}
			adminChecks = append(adminChecks, func() { succeeds(adm, adminPath) })
		case repoRead:
			refused(anon, 401)
			refused(nobody, 403)
			check(reader, path)
			check(deployer, path)
		case repoDeploy:
			refused(anon, 401)
			refused(nobody, 403)
			refused(reader, 403)
			check(deployer, path)
			adminChecks = append(adminChecks, func() { check(adm, adminPath) })
		case apiKeyOnly:
			for _, r := range []role{anon, nobody, reader, deployer, adm} {
				refused(r, 401)
			}
			succeeds(nobodyKey, path)
			succeeds(readerKey, path)
		case scimOnly, replicationOnly:
			for _, r := range []role{anon, nobody, reader, deployer, adm} {
				refused(r, 401)
			}
		case repoManage, adminOnly:
			refused(anon, 401)
			refused(nobody, 403)
			refused(reader, 403)
			refused(deployer, 403)
			adminChecks = append(adminChecks, func() { check(adm, adminPath) })
		default:
			t.Fatalf("route %q: unknown class %q", pattern, row.class)
		}
	}
	// Listings serve everyone, and show anonymous clients and users without a grant nothing of the private
	// repository.
	for _, r := range []role{anon, nobody} {
		for _, p := range []string{"/api/v1/repositories", "/api/v1/search?q=f.txt", "/api/v1/builds"} {
			res := do(t, "GET", a+p, nil, r.hdr)
			if res.code != 200 {
				t.Errorf("GET %s as %s: %d, want 200", p, r.name, res.code)
			}
			if strings.Contains(string(res.body), "priv") {
				t.Errorf("GET %s as %s shows the private repository: %s", p, r.name, res.body)
			}
		}
	}
	if b := mustDo(t, 200, "GET", a+"/api/v1/repositories", "", reader.hdr).body; !strings.Contains(string(b), `"priv"`) {
		t.Errorf("repositories as reader do not list priv: %s", b)
	}
	if b := mustDo(t, 200, "GET", a+"/api/v1/search?q=f.txt", "", reader.hdr).body; !strings.Contains(string(b), "f.txt") {
		t.Errorf("search as reader does not find f.txt: %s", b)
	}
	if b := mustDo(t, 200, "GET", a+"/api/v1/builds", "", reader.hdr).body; !strings.Contains(string(b), `"priv"`) {
		t.Errorf("builds as reader do not list the builds of priv: %s", b)
	}
	// A reader limited to other paths of priv sees neither the builds of f.txt nor any one of them.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"narrow","password":"`+userPW+`"}`, admin)
	quickPasswords(t, nd, "narrow")
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"priv-narrow","repositories":["priv"],"paths":["gone.txt"],
		"grants":[{"user":"narrow","actions":["read"]}]}`, admin)
	narrow := map[string]string{"Authorization": "Basic " + basic("narrow", userPW)}
	if b := mustDo(t, 200, "GET", a+"/api/v1/builds", "", narrow).body; strings.Contains(string(b), "priv") {
		t.Errorf("builds as a reader of other paths list the builds of priv/f.txt: %s", b)
	}
	mustDo(t, 403, "GET", a+"/api/v1/builds/app/1", "", narrow)
	// Someone else's permissions are for administrators (and the user themselves, checked above).
	if code := call(nobody, "GET", "/api/v1/users/reader/permissions", ""); code != 403 {
		t.Errorf("another user's permissions as nobody: %d, want 403", code)
	}
	// A service account's keys are managed by the members of its owner group (the reader here) and admins: others
	// are refused the listing and creation, and find none of its keys by id.
	mustDo(t, 201, "POST", a+"/api/v1/groups", `{"name":"sa-owners","members":["reader"]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"matrix-sa","kind":"service","ownerGroup":"sa-owners"}`, admin)
	saKey := `{"name":"matrix","serviceAccount":"matrix-sa"}`
	for _, c := range []struct {
		r    role
		want int
	}{{anon, 401}, {nobody, 403}, {deployer, 403}} {
		if code := call(c.r, "GET", "/api/v1/tokens?serviceAccount=matrix-sa", ""); code != c.want {
			t.Errorf("GET a service account's keys as %s = %d, want %d", c.r.name, code, c.want)
		}
		if code := call(c.r, "POST", "/api/v1/tokens", saKey); code != c.want {
			t.Errorf("POST a service account's key as %s = %d, want %d", c.r.name, code, c.want)
		}
	}
	for _, r := range []role{reader, adm} {
		if code := call(r, "GET", "/api/v1/tokens?serviceAccount=matrix-sa", ""); code != 200 {
			t.Errorf("GET a service account's keys as %s = %d, want 200", r.name, code)
		}
	}
	var saTok struct{ ID int64 }
	mustDo(t, 201, "POST", a+"/api/v1/tokens", saKey, reader.hdr).json(t, &saTok)
	keyPath := "/api/v1/tokens/" + strconv.FormatInt(saTok.ID, 10)
	for _, r := range []role{anon, nobody, deployer} {
		want := 404
		if r.name == anon.name {
			want = 401
		}
		if code := call(r, "POST", keyPath+"/rotate", ""); code != want {
			t.Errorf("rotate a service account's key as %s = %d, want %d", r.name, code, want)
		}
		if code := call(r, "DELETE", keyPath, ""); code != want {
			t.Errorf("revoke a service account's key as %s = %d, want %d", r.name, code, want)
		}
	}
	if code := call(reader, "POST", keyPath+"/rotate", ""); code != 200 {
		t.Errorf("rotate a service account's key as a member of its owner group = %d, want 200", code)
	}
	if code := call(reader, "DELETE", keyPath, ""); code != 204 {
		t.Errorf("revoke a service account's key as a member of its owner group = %d, want 204", code)
	}

	for _, c := range adminChecks {
		c()
	}

	// Every format: a private repository refuses reads by anonymous clients (401) and users without a grant (403),
	// and serves a reader; writes are refused to all three.
	for _, f := range format.All() {
		name := "m-" + f.Name()
		r := do(t, "POST", a+"/api/v1/repositories", strings.NewReader(`{"name":"`+name+`","format":"`+f.Name()+`","kind":"local"}`), admin)
		if r.code != 201 {
			t.Errorf("create a %s repository: %d %s", f.Name(), r.code, r.body)
			continue
		}
		mustDo(t, 200, "PUT", a+"/api/v1/permissions/priv-read", `{"name":"priv-read","repositories":["priv","`+name+`"],
			"grants":[{"user":"reader","actions":["read"]}]}`, admin)
		if rp, ok := formatReadPaths[f.Name()]; !ok {
			t.Errorf("format %s has no row in formatReadPaths", f.Name())
		} else {
			path := strings.ReplaceAll(rp, "{r}", name)
			for _, c := range []struct {
				r    role
				want int
			}{{anon, 401}, {nobody, 403}} {
				if code := call(c.r, "GET", path, ""); code != c.want {
					t.Errorf("%s: GET %s as %s = %d, want %d", f.Name(), path, c.r.name, code, c.want)
				}
			}
			if code := call(reader, "GET", path, ""); !allowed(code) {
				t.Errorf("%s: GET %s as a reader = %d", f.Name(), path, code)
			}
		}
		writes, ok := formatWritePaths[f.Name()]
		if !ok {
			t.Errorf("format %s has no row in formatWritePaths", f.Name())
		}
		for _, w := range writes {
			path := strings.ReplaceAll(w.path, "{r}", name)
			for _, c := range []struct {
				r    role
				want int
			}{{anon, 401}, {nobody, 403}, {reader, 403}} {
				if code := call(c.r, w.method, path, w.body); code != c.want {
					t.Errorf("%s: %s %s as %s = %d, want %d", f.Name(), w.method, path, c.r.name, code, c.want)
				}
			}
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
	"hex":         "/hex/{r}/packages/jason",
	"chef":        "/chef/{r}/universe",
	"bazel":       "/bazel/{r}/modules/rules_x/metadata.json",
	"puppet":      "/puppet/{r}/v3/releases?module=acme-tools",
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

// formatWrite is a write request on repository {r}, with a minimal body.
type formatWrite struct{ method, path, body string }

// formatWritePaths lists each format's upload, publish and push requests on repository {r}.
var formatWritePaths = map[string][]formatWrite{
	"ansible":   {{"POST", "/ansible/{r}/api/v3/artifacts/collections/", "x"}},
	"apk":       {{"PUT", "/apk/{r}/v3.20/main/tool.apk", "x"}},
	"apt":       {{"PUT", "/apt/{r}/upload/stable/main/hello.deb", "x"}},
	"cargo":     {{"PUT", "/cargo/{r}/api/v1/crates/new", "x"}},
	"cocoapods": {{"PUT", "/cocoapods/{r}/pods/Hello/1.0.0/Hello-1.0.0.tar.gz", "x"}},
	"composer":  {{"PUT", "/composer/{r}/hello.zip", "x"}},
	"conan":     {{"PUT", "/conan/{r}/v2/conans/hello/1.0/_/_/revisions/hrev1/files/conanfile.py", "x"}},
	"conda":     {{"PUT", "/conda/{r}/noarch/hello-1.0-py_0.conda", "x"}},
	"cran":      {{"PUT", "/cran/{r}/src/contrib/hello_1.0.1.tar.gz", "x"}},
	"docker": {
		{"POST", "/v2/{r}/app/blobs/uploads/", ""},
		{"PUT", "/v2/{r}/app/manifests/v1", `{"schemaVersion":2}`},
	},
	"generic":     {{"PUT", "/generic/{r}/new.txt", "x"}},
	"gitlfs":      {{"POST", "/gitlfs/{r}/objects/batch", `{"operation":"upload","objects":[]}`}},
	"go":          {{"PUT", "/go/{r}/example.org/mine/@v/v1.0.0.zip", "x"}},
	"helm":        {{"POST", "/helm/{r}/api/charts", "x"}},
	"hex":         {{"POST", "/hex/{r}/api/publish", "x"}},
	"chef":        {{"POST", "/chef/{r}/api/v1/cookbooks", "x"}},
	"bazel":       {{"POST", "/bazel/{r}/api/modules", "x"}},
	"puppet":      {{"POST", "/puppet/{r}/v3/releases", "x"}},
	"huggingface": {{"POST", "/huggingface/{r}/api/repos/create", `{"type":"model","name":"bert-tiny","organization":"corp"}`}},
	"maven":       {{"PUT", "/maven/{r}/org/example/lib/1.0/lib-1.0.jar", "x"}},
	"npm":         {{"PUT", "/npm/{r}/my-lib", `{"name":"my-lib"}`}},
	"nuget":       {{"PUT", "/nuget/{r}/api/v2/package/", "x"}},
	"pub":         {{"POST", "/pub/{r}/api/packages/versions/newUpload", "x"}},
	"pypi":        {{"POST", "/pypi/{r}/", "x"}},
	"rpm":         {{"PUT", "/rpm/{r}/el9/tool.rpm", "x"}},
	"rubygems":    {{"POST", "/rubygems/{r}/api/v1/gems", "x"}},
	"swift":       {{"PUT", "/swift/{r}/mona/LinkedList/1.1.0", "x"}},
	"terraform":   {{"PUT", "/terraform/{r}/modules/acme/app/aws/1.1.0.tar.gz", "x"}},
	"vagrant":     {{"POST", "/vagrant/{r}/api/v2/boxes", `{"box":{"username":"corp","name":"web"}}`}},
}
