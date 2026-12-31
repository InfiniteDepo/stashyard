// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// testToken is the token the fake Artifactory accepts. It is not a real token of anything.
const testToken = "test-token-not-real-0123456789"

// Values in the testdata that must never show up in output or in what is sent to Stashyard.
var testSecrets = []string{testToken, "MASKED-SECRET-PLACEHOLDER-1", "CREDENTIAL-IN-URL-PLACEHOLDER"}

// fakeArtifactory serves testdata/artifactory under /artifactory/, as Artifactory's REST API would, to requests with
// the test token. override, if set, answers first; it returns false to fall through to the files.
type fakeArtifactory struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
	override func(w http.ResponseWriter, r *http.Request) bool
}

func newFakeArtifactory(t *testing.T) *fakeArtifactory {
	t.Helper()
	f := &fakeArtifactory{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.URL.Path)
		override := f.override
		f.mu.Unlock()
		if override != nil && override(w, r) {
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken && r.Header.Get("X-JFrog-Art-Api") != testToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"status":401,"message":"Bad credentials"}]}`))
			return
		}
		rel, ok := strings.CutPrefix(r.URL.Path, "/artifactory/")
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join("testdata", "artifactory", filepath.FromSlash(rel)+".json"))
		if err != nil || strings.Contains(rel, "..") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"status":404,"message":"Not found"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeArtifactory) base() string { return f.URL + "/artifactory" }

// testLookup resolves the testdata's remote hosts: the example.org ones to a documentation address, the corp one to
// a private address; any other name does not resolve.
func testLookup(_ context.Context, host string) ([]netip.Addr, error) {
	switch host {
	case "repo.example.org", "registry.example.org", "pypi.example.org", "conda.example.org":
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	case "npm.corp.example.com":
		return []netip.Addr{netip.MustParseAddr("203.0.113.11"), netip.MustParseAddr("10.20.30.40")}, nil
	}
	return nil, errors.New("no such host")
}

var testOptions = Options{LookupHost: testLookup}

func (f *fakeArtifactory) source(t *testing.T) *Source {
	t.Helper()
	s, err := NewSource(f.base(), testToken, f.Client())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fakeStashyard is Stashyard's REST API in memory: enough of it for the import, with its main checks (names taken,
// members and grantees that must exist). It records every write.
type fakeStashyard struct {
	repos, users, groups, targets map[string]map[string]any
	writes                        []string
	bodies                        []string
	failOn                        string // a "METHOD path" that fails
}

func newFakeStashyard() *fakeStashyard {
	return &fakeStashyard{repos: map[string]map[string]any{}, users: map[string]map[string]any{
		"admin": {"username": "admin", "email": "", "kind": "user", "source": "local", "admin": true, "disabled": false},
	}, groups: map[string]map[string]any{}, targets: map[string]map[string]any{}}
}

type apiErr struct {
	status int
	msg    string
}

func (e *apiErr) Error() string { return fmt.Sprintf("server returned %d: %s", e.status, e.msg) }

func sortedValues(m map[string]map[string]any) []map[string]any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]map[string]any, 0, len(m))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func roundTrip(in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func (s *fakeStashyard) Do(_ context.Context, method, path string, body, out any) error {
	var in map[string]any
	if body != nil {
		b, _ := json.Marshal(body)
		s.bodies = append(s.bodies, string(b))
		_ = json.Unmarshal(b, &in)
	}
	if method != "GET" {
		s.writes = append(s.writes, method+" "+path)
		if s.failOn == method+" "+path {
			return &apiErr{400, "invalid: refused by the test"}
		}
	}
	parts := strings.Split(strings.TrimPrefix(path, "/api/v1/"), "/")
	name := ""
	if len(parts) > 1 {
		name, _ = url.PathUnescape(parts[1])
	}
	var coll map[string]map[string]any
	var listKey, nameKey string
	switch parts[0] {
	case "repositories":
		coll, listKey, nameKey = s.repos, "repositories", "name"
	case "users":
		coll, listKey, nameKey = s.users, "users", "username"
	case "groups":
		coll, listKey, nameKey = s.groups, "groups", "name"
	case "permissions":
		coll, listKey, nameKey = s.targets, "permissions", "name"
	default:
		return &apiErr{404, "no such endpoint"}
	}
	switch {
	case method == "GET" && name == "":
		return roundTrip(map[string]any{listKey: sortedValues(coll)}, out)
	case method == "POST" && name == "":
		n, _ := in[nameKey].(string)
		if coll[n] != nil {
			return &apiErr{409, n + " already exists"}
		}
		if err := s.check(parts[0], in); err != nil {
			return err
		}
		if parts[0] == "users" {
			in["kind"], in["source"], in["disabled"] = "user", "local", false
		}
		in["createdAt"] = "2026-12-30T00:00:00Z"
		coll[n] = in
		return nil
	case method == "PUT" || method == "PATCH" || method == "DELETE":
		return &apiErr{400, "the import must only create"}
	}
	return &apiErr{405, "method not allowed"}
}

// check refuses what Stashyard refuses and the import must never send: passwords, members and grantees that do not
// exist, server-set fields.
func (s *fakeStashyard) check(kind string, in map[string]any) error {
	if _, ok := in["updatedAt"]; ok {
		return &apiErr{400, "updatedAt is set by the server"}
	}
	switch kind {
	case "repositories":
		if r, ok := in["remote"].(map[string]any); ok {
			for _, k := range []string{"password", "username", "passwordSet"} {
				if _, ok := r[k]; ok {
					return &apiErr{400, "the import must not send remote." + k}
				}
			}
		}
		if v, ok := in["virtual"].(map[string]any); ok {
			members, _ := v["members"].([]any)
			for _, m := range members {
				if s.repos[m.(string)] == nil {
					return &apiErr{400, fmt.Sprintf("member %q does not exist", m)}
				}
			}
		}
	case "users":
		if _, ok := in["password"]; ok {
			return &apiErr{400, "the import must not send a password"}
		}
	case "groups":
		members, _ := in["members"].([]any)
		for _, m := range members {
			if s.users[m.(string)] == nil {
				return &apiErr{400, fmt.Sprintf("user %q does not exist", m)}
			}
		}
	case "permissions":
		grants, _ := in["grants"].([]any)
		for _, g := range grants {
			gm := g.(map[string]any)
			if u, _ := gm["user"].(string); u != "" && s.users[u] == nil {
				return &apiErr{400, fmt.Sprintf("user %q does not exist", u)}
			}
			if gr, _ := gm["group"].(string); gr != "" && s.groups[gr] == nil {
				return &apiErr{400, fmt.Sprintf("group %q does not exist", gr)}
			}
		}
	}
	return nil
}
