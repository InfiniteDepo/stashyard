// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/infinitedepo/stashyard/internal/config"
)

// mcpOn turns on the MCP endpoint (ADR 0021).
func mcpOn(c *config.Config) {
	c.MCP.Enabled = true
	// Tests send requests far faster than a client would.
	c.MCP.Rate = config.MCPRate{PerSecond: 1000000, Burst: 1000000}
}

// bearer adds an API key to every request of an MCP client.
type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// mcpClient connects the Go SDK's client to base/mcp with an API key.
func mcpClient(t *testing.T, base, key string) *sdk.ClientSession {
	t.Helper()
	c := sdk.NewClient(&sdk.Implementation{Name: "stashyard-test", Version: "1"}, nil)
	cs, err := c.Connect(t.Context(), &sdk.StreamableClientTransport{Endpoint: base + "/mcp",
		HTTPClient: &http.Client{Transport: bearer(key)}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatalf("connect to %s/mcp: %v", base, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// mcpCall calls a tool and decodes its structured result; it returns the message of a tool error.
func mcpCall(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any, out any) string {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.IsError {
		if len(res.Content) == 0 {
			return "error"
		}
		return res.Content[0].(*sdk.TextContent).Text
	}
	b, _ := json.Marshal(res.StructuredContent)
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s: %v in %s", name, err, b)
		}
	}
	return ""
}

// apiKey creates an API key for a user who signs in with userPW.
func apiKey(t *testing.T, base, user string) string {
	t.Helper()
	var k struct{ Secret string }
	mustDo(t, 201, "POST", base+"/api/v1/tokens", `{"name":"mcp"}`,
		map[string]string{"Authorization": "Basic " + basic(user, userPW), "Content-Type": "application/json"}).json(t, &k)
	return k.Secret
}

// TestMCP: the MCP endpoint finds packages, images, versions, metadata and vulnerabilities on either node of a
// cluster, with the caller's permissions, and shows a caller without read access nothing.
func TestMCP(t *testing.T) {
	off := cluster(t, 1)[0]
	if r := do(t, "POST", off.url+"/mcp", strings.NewReader("{}"), admin); r.code != 404 {
		t.Errorf("/mcp with mcp.enabled off = %d, want the generic 404", r.code)
	}

	nodes := clusterWith(t, 2, mcpOn)
	a, b := nodes[0].url, nodes[1].url
	feed := osvZip(t, osvRecord("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "lodash", "HIGH", "4.17.21"))
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=npm", string(feed), admin)
	createRepo(t, a, `{"name":"js","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"secret","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"images","format":"docker","kind":"local"}`)
	uploadPkg(t, a, "js", "lodash/4.17.20/lodash.tgz", "pkg:npm/lodash@4.17.20", nil)
	uploadPkg(t, a, "js", "lodash/4.17.21/lodash.tgz", "pkg:npm/lodash@4.17.21", nil)
	uploadPkg(t, a, "secret", "lodash/9.9.9/lodash.tgz", "pkg:npm/lodash@9.9.9", nil)
	cfg := pushBlob(t, a, "images/team/app", []byte(`{"architecture":"amd64"}`), admin)
	layer := pushBlob(t, a, "images/team/app", []byte("layer"), admin)
	manifest := imageManifest(cfg, 24, map[string]int{layer: 5}, nil)
	mustDo(t, 201, "PUT", a+"/v2/images/team/app/manifests/1.0", string(manifest),
		with(admin, "Content-Type", ociManifest))
	for _, u := range []string{"reader", "nobody"} {
		mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"`+u+`","password":"`+userPW+`"}`, admin)
	}
	quickPasswords(t, nodes[0], "reader", "nobody")
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"mcp-read","repositories":["js","images"],
		"grants":[{"user":"reader","actions":["read"]}]}`, admin)
	readerKey, nobodyKey := apiKey(t, a, "reader"), apiKey(t, a, "nobody")

	// Without an API key, or with a password, nothing is answered.
	for _, hdr := range []map[string]string{nil, {"Authorization": "Basic " + basic("reader", userPW)}} {
		r := do(t, "POST", a+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
			with(hdr, "Content-Type", "application/json", "Accept", "application/json, text/event-stream"))
		if r.code != 401 || !strings.HasPrefix(r.hdr.Get("WWW-Authenticate"), "Bearer") || bytes.Contains(r.body, []byte("artifact")) {
			t.Errorf("without an API key: %d %v %s", r.code, r.hdr, r.body)
		}
	}

	// No stream to open and no session to end.
	for _, m := range []string{"GET", "DELETE"} {
		if r := do(t, m, a+"/mcp", nil, with(admin, "Accept", "text/event-stream")); r.code != http.StatusMethodNotAllowed {
			t.Errorf("%s /mcp = %d, want 405", m, r.code)
		}
	}

	for _, base := range []string{a, b} {
		cs := mcpClient(t, base, readerKey)
		tools, err := cs.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(tools.Tools) != 6 {
			t.Errorf("%s: %d tools", base, len(tools.Tools))
		}
		var found struct {
			Results []struct{ Repository, Path, PURL string }
		}
		mcpCall(t, cs, "artifacts_search", map[string]any{"query": "lodash"}, &found)
		var paths []string
		for _, h := range found.Results {
			paths = append(paths, h.Repository+"/"+h.Path)
		}
		if !slices.Equal(paths, []string{"js/lodash/4.17.21/lodash.tgz", "js/lodash/4.17.20/lodash.tgz"}) {
			t.Errorf("%s: search = %v", base, paths)
		}
		var versions struct{ Versions []struct{ Version string } }
		mcpCall(t, cs, "package_versions", map[string]any{"purl": "pkg:npm/lodash"}, &versions)
		if len(versions.Versions) != 2 || versions.Versions[0].Version != "4.17.21" {
			t.Errorf("%s: versions = %+v", base, versions)
		}
		var art struct {
			Digest, SHA1, PURL string
			Size               int64
			Vulnerabilities    struct {
				Findings int
				Failed   bool
			}
		}
		mcpCall(t, cs, "artifact_get", map[string]any{"repository": "js", "path": "lodash/4.17.20/lodash.tgz"}, &art)
		if art.PURL != "pkg:npm/lodash@4.17.20" || art.Size != int64(len("content of pkg:npm/lodash@4.17.20")) ||
			!strings.HasPrefix(art.Digest, "sha256:") || art.Vulnerabilities.Findings != 1 {
			t.Errorf("%s: artifact = %+v", base, art)
		}
		var d struct {
			Findings []struct{ ID string }
			Failed   bool
		}
		mcpCall(t, cs, "vulnerabilities_for_artifact", map[string]any{"repository": "js", "path": "lodash/4.17.20/lodash.tgz"}, &d)
		if len(d.Findings) != 1 || d.Findings[0].ID != "CVE-2021-23337" || !d.Failed {
			t.Errorf("%s: vulnerabilities = %+v", base, d)
		}
		var tags struct {
			Tags []struct{ Tag, Digest string }
		}
		mcpCall(t, cs, "image_tags", map[string]any{"repository": "images", "image": "team/app"}, &tags)
		if len(tags.Tags) != 1 || tags.Tags[0].Tag != "1.0" || tags.Tags[0].Digest != "sha256:"+sum(manifest) {
			t.Errorf("%s: tags = %+v", base, tags)
		}
		var mf struct{ UntrustedMetadata struct{ Blobs []string } }
		mcpCall(t, cs, "artifact_get", map[string]any{"repository": "images", "path": "team/app/_manifests/" + tags.Tags[0].Digest}, &mf)
		if !slices.Contains(mf.UntrustedMetadata.Blobs, layer) {
			t.Errorf("%s: manifest = %+v", base, mf)
		}
	}

	// A caller without read access gets nothing, and the private repository answers as a missing one.
	cs := mcpClient(t, b, nobodyKey)
	var repos struct{ Repositories []any }
	mcpCall(t, cs, "repositories_list", nil, &repos)
	var found struct{ Results []any }
	mcpCall(t, cs, "artifacts_search", map[string]any{"query": "lodash"}, &found)
	var versions struct{ Versions []any }
	mcpCall(t, cs, "package_versions", map[string]any{"purl": "pkg:npm/lodash"}, &versions)
	if len(repos.Repositories)+len(found.Results)+len(versions.Versions) != 0 {
		t.Errorf("nobody sees %v %v %v", repos, found, versions)
	}
	hidden := mcpCall(t, cs, "artifact_get", map[string]any{"repository": "secret", "path": "lodash/9.9.9/lodash.tgz"}, nil)
	missing := mcpCall(t, cs, "artifact_get", map[string]any{"repository": "nosuch", "path": "lodash/9.9.9/lodash.tgz"}, nil)
	if hidden == "" || strings.ReplaceAll(hidden, "secret", "nosuch") != missing {
		t.Errorf("hidden %q, missing %q", hidden, missing)
	}

	// Counted by tool, and as the mcp handler.
	m := string(mustDo(t, 200, "GET", a+"/metrics", "", admin).body)
	for _, want := range []string{`stashyard_mcp_tool_calls_total{outcome="ok",tool="artifacts_search"}`,
		`stashyard_mcp_tool_calls_total{outcome="error",tool="artifact_get"}`, `handler="mcp"`} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// TestMCPServiceKeys: with mcp.apiKeys service, only service accounts' keys are accepted.
func TestMCPServiceKeys(t *testing.T) {
	nd := clusterWith(t, 1, func(c *config.Config) { mcpOn(c); c.MCP.APIKeys = config.MCPKeysService })[0]
	mustDo(t, 201, "POST", nd.url+"/api/v1/users", `{"username":"person","password":"`+userPW+`"}`, admin)
	quickPasswords(t, nd, "person")
	mustDo(t, 201, "POST", nd.url+"/api/v1/groups", `{"name":"bots","members":["person"]}`, admin)
	mustDo(t, 201, "POST", nd.url+"/api/v1/users", `{"username":"bot","kind":"service","ownerGroup":"bots"}`, admin)
	var sa struct{ Secret string }
	mustDo(t, 201, "POST", nd.url+"/api/v1/tokens", `{"name":"mcp","serviceAccount":"bot"}`,
		map[string]string{"Authorization": "Basic " + basic("person", userPW), "Content-Type": "application/json"}).json(t, &sa)
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	hdr := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	if r := do(t, "POST", nd.url+"/mcp", strings.NewReader(list), with(hdr, "Authorization", "Bearer "+apiKey(t, nd.url, "person"))); r.code != 403 {
		t.Errorf("a person's key = %d %s", r.code, r.body)
	}
	if r := do(t, "POST", nd.url+"/mcp", strings.NewReader(list), with(hdr, "Authorization", "Bearer "+sa.Secret)); r.code != 200 {
		t.Errorf("a service account's key = %d %s", r.code, r.body)
	}
}

// TestMCPKeys: the endpoint honours everything an API key carries, as /api/v1 does: its repositories, its expiry and
// its revocation; the bootstrap token is no API key; and a virtual repository shows nothing of a member the caller
// may not read.
func TestMCPKeys(t *testing.T) {
	nd := clusterWith(t, 1, mcpOn)[0]
	a := nd.url
	createRepo(t, a, `{"name":"js","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"other","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"images","format":"docker","kind":"local"}`)
	createRepo(t, a, `{"name":"all-images","format":"docker","kind":"virtual","virtual":{"members":["images"]}}`)
	uploadPkg(t, a, "js", "lodash/4.17.21/lodash.tgz", "pkg:npm/lodash@4.17.21", nil)
	cfg := pushBlob(t, a, "images/team/app", []byte(`{"architecture":"amd64"}`), admin)
	mustDo(t, 201, "PUT", a+"/v2/images/team/app/manifests/1.0", string(imageManifest(cfg, 24, nil, nil)),
		with(admin, "Content-Type", ociManifest))
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"reader","password":"`+userPW+`"}`, admin)
	quickPasswords(t, nd, "reader")
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"mcp-read","repositories":["js","other","all-images"],
		"grants":[{"user":"reader","actions":["read"]}]}`, admin)
	key := func(body string) (int64, string) {
		var k struct {
			Token  struct{ ID int64 }
			ID     int64
			Secret string
		}
		mustDo(t, 201, "POST", a+"/api/v1/tokens", body,
			map[string]string{"Authorization": "Basic " + basic("reader", userPW), "Content-Type": "application/json"}).json(t, &k)
		return max(k.ID, k.Token.ID), k.Secret
	}
	list := func(secret string) int {
		return do(t, "POST", a+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
			map[string]string{"Authorization": "Bearer " + secret, "Content-Type": "application/json",
				"Accept": "application/json, text/event-stream"}).code
	}

	// A key limited to other repositories finds nothing in js.
	_, scoped := key(`{"name":"scoped","repositories":["other"]}`)
	cs := mcpClient(t, a, scoped)
	var found struct{ Results []any }
	mcpCall(t, cs, "artifacts_search", map[string]any{"query": "lodash"}, &found)
	var versions struct{ Versions []any }
	mcpCall(t, cs, "package_versions", map[string]any{"purl": "pkg:npm/lodash"}, &versions)
	if len(found.Results)+len(versions.Versions) != 0 {
		t.Errorf("a key for other repositories finds %v %v", found, versions)
	}
	if msg := mcpCall(t, cs, "artifact_get", map[string]any{"repository": "js", "path": "lodash/4.17.21/lodash.tgz"}, nil); !strings.Contains(msg, "not found") {
		t.Errorf("a key for other repositories reads js: %q", msg)
	}

	// A virtual repository the reader may read, over a member they may not: nothing of the member shows.
	_, full := key(`{"name":"full"}`)
	cs = mcpClient(t, a, full)
	var tags struct{ Tags []any }
	mcpCall(t, cs, "image_tags", map[string]any{"repository": "all-images", "image": "team/app"}, &tags)
	if len(tags.Tags) != 0 {
		t.Errorf("tags of an unreadable member: %v", tags)
	}
	if msg := mcpCall(t, cs, "artifact_get", map[string]any{"repository": "all-images", "path": "team/app/_tags/1.0"}, nil); !strings.Contains(msg, "not found") {
		t.Errorf("a tag of an unreadable member: %q", msg)
	}

	// An expired key, a revoked key and the bootstrap token are refused.
	expID, expired := key(`{"name":"expiring"}`)
	if code := list(expired); code != 200 {
		t.Fatalf("a fresh key: %d", code)
	}
	if _, err := nd.app.Pool.Exec(t.Context(), "UPDATE tokens SET expires_at = now() - interval '1 minute' WHERE id = $1", expID); err != nil {
		t.Fatal(err)
	}
	revID, revoked := key(`{"name":"revoked"}`)
	mustDo(t, 204, "DELETE", a+"/api/v1/tokens/"+strconv.FormatInt(revID, 10), "",
		map[string]string{"Authorization": "Basic " + basic("reader", userPW)})
	for name, secret := range map[string]string{"expired": expired, "revoked": revoked,
		"bootstrap": strings.TrimPrefix(admin["Authorization"], "Bearer ")} {
		if code := list(secret); code != 401 {
			t.Errorf("the %s key: %d, want 401", name, code)
		}
	}
}
