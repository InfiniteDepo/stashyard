// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"

	"gopkg.in/yaml.v3"
)

func newTest(t *testing.T, h http.HandlerFunc, cfg Options) (*Client, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	cfg.URL = srv.URL
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	return c, &waits
}

func TestRetriesHonourRetryAfter(t *testing.T) {
	var n atomic.Int32
	c, waits := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		switch n.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "r1", "format": "generic", "kind": "local"})
		}
	}, Options{MaxRetries: 3})
	got, err := c.GetRepository(context.Background(), "r1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "r1" || n.Load() != 3 {
		t.Fatalf("got %+v after %d requests", got, n.Load())
	}
	// The second Retry-After is capped.
	if want := []time.Duration{3 * time.Second, 30 * time.Second}; len(*waits) != 2 || (*waits)[0] != want[0] || (*waits)[1] != want[1] {
		t.Fatalf("waits %v, want %v", *waits, want)
	}
}

func TestRetriesResendTheBody(t *testing.T) {
	var n atomic.Int32
	c, _ := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		var in apimodel.Group
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name != "g1" {
			t.Errorf("attempt %d: body %+v, %v", n.Load()+1, in, err)
		}
		if n.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(in)
	}, Options{MaxRetries: 2})
	if _, err := c.CreateGroup(context.Background(), &apimodel.Group{Name: "g1"}); err != nil {
		t.Fatal(err)
	}
}

// A 503 can come after a create has committed (database failover), so a POST is not repeated;
// PUT, PATCH and DELETE are.
func TestServiceUnavailableRetriesOnlyIdempotentRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*Client) error
		want int32
	}{
		{"POST", func(c *Client) error {
			_, err := c.CreateGroup(context.Background(), &apimodel.Group{Name: "g1"})
			return err
		}, 1},
		{"PUT", func(c *Client) error {
			_, err := c.UpdateGroup(context.Background(), "g1", &apimodel.Group{Name: "g1"})
			return err
		}, 3},
		{"DELETE", func(c *Client) error { return c.DeleteGroup(context.Background(), "g1") }, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			c, _ := newTest(t, func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			}, Options{MaxRetries: 2})
			var e *Error
			if err := tc.call(c); !errors.As(err, &e) || e.Status != 503 || n.Load() != tc.want {
				t.Fatalf("err %v after %d requests, want 503 after %d", err, n.Load(), tc.want)
			}
		})
	}
}

func TestGivesUpAfterMaxRetries(t *testing.T) {
	var n atomic.Int32
	c, waits := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Header().Set("X-Request-Id", "req-1")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"service temporarily unavailable; retry shortly"}`))
	}, Options{MaxRetries: 2})
	err := c.DeleteGroup(context.Background(), "g1")
	var e *Error
	if !errors.As(err, &e) || e.Status != 503 || n.Load() != 3 || len(*waits) != 2 {
		t.Fatalf("err %v after %d requests and %d waits", err, n.Load(), len(*waits))
	}
	for _, w := range *waits {
		if w < 500*time.Millisecond || w > 2*time.Second {
			t.Errorf("backoff %v out of range", w)
		}
	}
	if !strings.Contains(err.Error(), "(request ID req-1)") || !strings.Contains(err.Error(), "retry shortly") {
		t.Errorf("message %q", err)
	}
}

// Since #96, withheld errors are generic and name the request ID themselves; it is not repeated.
func TestErrorCarriesTheRequestID(t *testing.T) {
	c, _ := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "abc123")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request (request ID abc123)"}`))
	}, Options{})
	_, err := c.GetUser(context.Background(), "u")
	if err == nil || strings.Count(err.Error(), "abc123") != 1 || !strings.Contains(err.Error(), "400") {
		t.Fatalf("err %v", err)
	}
	if IsNotFound(err) {
		t.Error("400 is not a 404")
	}
	c, _ = newTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"repository not found"}`))
	}, Options{})
	if _, err := c.GetRepository(context.Background(), "x"); !IsNotFound(err) {
		t.Fatalf("err %v", err)
	}
}

func TestAuthentication(t *testing.T) {
	for _, tc := range []struct {
		cfg  Options
		want string
	}{
		{Options{Token: "sy_x"}, "Bearer sy_x"},
		{Options{Username: "admin", Password: "pw"}, "Basic YWRtaW46cHc="},
		{Options{}, ""},
	} {
		var got string
		c, _ := newTest(t, func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{}`))
		}, tc.cfg)
		if _, err := c.GetSystemInfo(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("Authorization %q, want %q", got, tc.want)
		}
	}
}

func TestNewRejectsBadURLs(t *testing.T) {
	for _, u := range []string{"", "registry.example.org", "ftp://registry.example.org", "https://u:p@registry.example.org"} {
		if _, err := New(Options{URL: u}); err == nil {
			t.Errorf("New(%q) succeeded", u)
		}
	}
	if _, err := New(Options{URL: "https://registry.example.org", CACertFile: "/nonexistent"}); err == nil {
		t.Error("a missing ca_cert_file is accepted")
	}
}

// TestPathsInSpec calls every API method of the client and checks that each request's method and path is an
// operation of api/openapi.yaml: the models are generated from the spec, and this keeps the hand-written paths in
// step with it.
func TestPathsInSpec(t *testing.T) {
	raw, err := os.ReadFile("../../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	type op struct{ method, path string }
	var seen []op
	c, _ := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, op{r.Method, r.URL.EscapedPath()})
		_, _ = w.Write([]byte(`{}`))
	}, Options{})
	ctx := context.Background()
	calls := []func() error{
		func() error { _, err := c.ListRepositories(ctx); return err },
		func() error { _, err := c.GetRepository(ctx, "r"); return err },
		func() error { _, err := c.CreateRepository(ctx, &apimodel.Repository{}); return err },
		func() error { _, err := c.UpdateRepository(ctx, "r", &apimodel.Repository{}); return err },
		func() error { return c.DeleteRepository(ctx, "r") },
		func() error { _, err := c.ListUsers(ctx); return err },
		func() error { _, err := c.GetUser(ctx, "u"); return err },
		func() error { _, err := c.CreateUser(ctx, &apimodel.PostApiV1UsersJSONBody{}); return err },
		func() error { _, err := c.UpdateUser(ctx, "u", &apimodel.PatchApiV1UsersNameJSONBody{}); return err },
		func() error { return c.SetPassword(ctx, "u", "p", false) },
		func() error { return c.DeleteUser(ctx, "u") },
		func() error { _, err := c.ListGroups(ctx); return err },
		func() error { _, err := c.GetGroup(ctx, "g"); return err },
		func() error { _, err := c.CreateGroup(ctx, &apimodel.Group{}); return err },
		func() error { _, err := c.UpdateGroup(ctx, "g", &apimodel.Group{}); return err },
		func() error { return c.DeleteGroup(ctx, "g") },
		func() error { _, err := c.GetPermission(ctx, "p"); return err },
		func() error { _, err := c.CreatePermission(ctx, &apimodel.PermissionTarget{}); return err },
		func() error { _, err := c.UpdatePermission(ctx, "p", &apimodel.PermissionTarget{}); return err },
		func() error { _, err := c.GetPermissionDocument(ctx, "p"); return err },
		func() error { return c.DeletePermission(ctx, "p") },
		func() error { _, err := c.CreateToken(ctx, &apimodel.PostApiV1TokensJSONBody{}); return err },
		func() error { _, err := c.ListTokens(ctx, "sa"); return err },
		func() error { _, err := c.ListAllTokens(ctx); return err },
		func() error { _, err := c.RotateToken(ctx, 1); return err },
		func() error { return c.RevokeToken(ctx, 1) },
		func() error { _, err := c.GetWebhook(ctx, "", 1); return err },
		func() error { _, err := c.GetWebhook(ctx, "r", 1); return err },
		func() error { _, err := c.CreateWebhook(ctx, "", &apimodel.WebhookInput{}); return err },
		func() error { _, err := c.CreateWebhook(ctx, "r", &apimodel.WebhookInput{}); return err },
		func() error { _, err := c.UpdateWebhook(ctx, "", 1, &apimodel.WebhookInput{}); return err },
		func() error { _, err := c.UpdateWebhook(ctx, "r", 1, &apimodel.WebhookInput{}); return err },
		func() error { return c.DeleteWebhook(ctx, "", 1) },
		func() error { return c.DeleteWebhook(ctx, "r", 1) },
		func() error { _, err := c.GetTrustRule(ctx, "t"); return err },
		func() error { _, err := c.PutTrustRule(ctx, "t", &apimodel.TrustRule{}); return err },
		func() error { return c.DeleteTrustRule(ctx, "t") },
		func() error { _, err := c.GetException(ctx, 1); return err },
		func() error { _, err := c.CreateException(ctx, &apimodel.VulnException{}); return err },
		func() error { return c.DeleteException(ctx, 1) },
		func() error { _, err := c.ListSettings(ctx); return err },
		func() error { _, err := c.PutSetting(ctx, "tokenPolicy", &apimodel.TokenPolicySetting{}); return err },
		func() error { return c.ResetSetting(ctx, "tokenPolicy") },
		func() error { _, err := c.GetSystemInfo(ctx); return err },
		func() error { _, err := c.GetFormat(ctx, "generic"); return err },
	}
	for _, call := range calls {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != len(calls) {
		t.Fatalf("%d requests for %d calls", len(seen), len(calls))
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	for _, o := range seen {
		found := false
		for tmpl, ops := range spec.Paths {
			pat := strings.ReplaceAll(regexp.QuoteMeta(param.ReplaceAllString(tmpl, "\x00")), "\x00", "[^/]+")
			re := regexp.MustCompile("^" + pat + "$")
			if _, ok := ops[strings.ToLower(o.method)]; ok && re.MatchString(o.path) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s %s is not an operation of api/openapi.yaml", o.method, o.path)
		}
	}
}

// TestSetPasswordSendsRevokeKeys: the server deletes a user's keys with a new password unless told not to, so the
// client always says which it wants.
func TestSetPasswordSendsRevokeKeys(t *testing.T) {
	var bodies []map[string]any
	c, _ := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		bodies = append(bodies, b)
		w.WriteHeader(http.StatusNoContent)
	}, Options{})
	for _, revoke := range []bool{false, true} {
		if err := c.SetPassword(context.Background(), "u", "a-new-password", revoke); err != nil {
			t.Fatal(err)
		}
	}
	if len(bodies) != 2 || bodies[0]["revokeKeys"] != false || bodies[1]["revokeKeys"] != true {
		t.Fatalf("bodies = %v", bodies)
	}
}
