// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

const hookSecret = "end-to-end-webhook-secret"

// hookReceiver records the events of signed deliveries and refuses unsigned ones.
type hookReceiver struct {
	srv    *httptest.Server
	mu     sync.Mutex
	events []map[string]any
	bad    int
}

func newHookReceiver(t *testing.T) *hookReceiver {
	h := &hookReceiver{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		m := hmac.New(sha256.New, []byte(hookSecret))
		m.Write([]byte(r.Header.Get("X-Stashyard-Timestamp") + "." + r.Header.Get("X-Stashyard-Delivery") + "."))
		m.Write(body)
		ts, _ := strconv.ParseInt(r.Header.Get("X-Stashyard-Timestamp"), 10, 64)
		if !hmac.Equal([]byte("sha256="+hex.EncodeToString(m.Sum(nil))), []byte(r.Header.Get("X-Stashyard-Signature-256"))) ||
			time.Since(time.Unix(ts, 0)).Abs() > 5*time.Minute {
			h.mu.Lock()
			h.bad++
			h.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var ev map[string]any
		_ = json.Unmarshal(body, &ev)
		h.mu.Lock()
		h.events = append(h.events, ev)
		h.mu.Unlock()
	}))
	t.Cleanup(h.srv.Close)
	return h
}

// wait returns the events once n have arrived.
func (h *hookReceiver) wait(t *testing.T, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		h.mu.Lock()
		got := append([]map[string]any(nil), h.events...)
		bad := h.bad
		h.mu.Unlock()
		if bad > 0 {
			t.Fatalf("%d deliveries with bad signatures", bad)
		}
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d events, want %d: %v", len(got), n, got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func allowLoopbackWebhooks(c *config.Config) {
	c.Webhooks.AllowedNetworks = []string{"127.0.0.0/8"}
	c.Webhooks.RepositoryAllowedNetworks = []string{"127.0.0.0/8"}
	c.Webhooks.Backoff = 50 * time.Millisecond
	c.Webhooks.MaxBackoff = 200 * time.Millisecond
}

// TestWebhooksEndToEnd: every event type reaches the webhooks that want it, signed, from a two-node cluster; the
// API never returns secrets, refuses blocked addresses, and audits changes.
func TestWebhooksEndToEnd(t *testing.T) {
	nodes := clusterWith(t, 2, allowLoopbackWebhooks)
	a, b := nodes[0].url, nodes[1].url
	repoHook, globalHook := newHookReceiver(t), newHookReceiver(t)

	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local","anonymousRead":true,"local":{"allowOverwrite":true}}`)
	createRepo(t, a, `{"name":"product","format":"generic","kind":"virtual","virtual":{"members":["libs"]}}`)
	var hook struct {
		ID         int64
		Repository string
	}
	r := mustDo(t, 201, "POST", a+"/api/v1/repositories/libs/webhooks",
		`{"url":"`+repoHook.srv.URL+`/libs?token=query-token","events":["artifact.uploaded","artifact.overwritten","artifact.deleted","download.blocked"],"secret":"`+hookSecret+`"}`, admin)
	r.json(t, &hook)
	if hook.Repository != "libs" || bytes.Contains(r.body, []byte(hookSecret)) || bytes.Contains(r.body, []byte("secret")) {
		t.Fatalf("created webhook: %s", r.body)
	}
	mustDo(t, 201, "POST", a+"/api/v1/webhooks", `{"url":"`+globalHook.srv.URL+`","events":["*"],"secret":"`+hookSecret+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/repositories/product/webhooks",
		`{"url":"`+repoHook.srv.URL+`/product","events":["release.created"],"secret":"`+hookSecret+`"}`, admin)

	// Without a secret, one is generated and returned once; changing the URL needs a new secret.
	var gen struct {
		ID     int64
		Secret string
	}
	mustDo(t, 201, "POST", a+"/api/v1/webhooks", `{"url":"https://registry.example.org/gen","events":["user.disabled"],"enabled":false}`, admin).json(t, &gen)
	if len(gen.Secret) != 64 {
		t.Fatalf("generated secret: %q", gen.Secret)
	}
	genURL := a + "/api/v1/webhooks/" + strconv.FormatInt(gen.ID, 10)
	if r := mustDo(t, 200, "GET", genURL, "", admin); bytes.Contains(r.body, []byte(gen.Secret)) {
		t.Fatal("the generated secret is returned again")
	}
	mustDo(t, 400, "PUT", genURL, `{"url":"https://registry.example.org/other","events":["user.disabled"],"enabled":false}`, admin)
	mustDo(t, 200, "PUT", genURL, `{"url":"https://registry.example.org/other","events":["user.disabled"],"enabled":false,"secret":"`+hookSecret+`"}`, admin)
	mustDo(t, 204, "DELETE", genURL, "", admin)
	// Plain http to a host outside the allowed networks is refused.
	mustDo(t, 400, "POST", a+"/api/v1/webhooks", `{"url":"http://192.0.2.10/hook","events":["*"],"secret":"`+hookSecret+`"}`, admin)

	// Refused: a per-repository webhook for user events, a metadata address, credentials in the URL, a short secret.
	mustDo(t, 400, "POST", a+"/api/v1/repositories/libs/webhooks", `{"url":"https://registry.example.org/","events":["user.disabled"],"secret":"`+hookSecret+`"}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/webhooks", `{"url":"http://169.254.169.254/latest/meta-data/","events":["*"],"secret":"`+hookSecret+`"}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/webhooks", `{"url":"https://user:pw@registry.example.org/","events":["*"],"secret":"`+hookSecret+`"}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/webhooks", `{"url":"https://registry.example.org/","events":["*"],"secret":"short"}`, admin)

	// Artifact events, from either node.
	mustDo(t, 201, "PUT", a+"/generic/libs/app/1.0/app.jar", "one", admin)
	mustDo(t, 201, "PUT", b+"/generic/libs/app/1.0/app.jar", "two", admin)
	mustDo(t, 201, "PUT", a+"/generic/libs/app/1.1/app.jar", "three", admin)
	mustDo(t, 204, "DELETE", b+"/generic/libs/app/1.1/app.jar", "", admin)
	// A release of the virtual repository.
	mustDo(t, 201, "POST", a+"/api/v1/repositories/product/releases", `{"name":"1.0","artifacts":[{"path":"app/1.0/app.jar"}]}`, admin)
	// A user disabled.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"leaver","password":"`+userPW+`"}`, admin)
	mustDo(t, 200, "PATCH", a+"/api/v1/users/leaver", `{"disabled":true}`, admin)
	mustDo(t, 200, "PATCH", a+"/api/v1/users/leaver", `{"disabled":true}`, admin) // already disabled: no event

	repoEvents := repoHook.wait(t, 5)
	types := map[string]int{}
	for _, ev := range repoEvents {
		types[fmt.Sprint(ev["event"])]++
	}
	if types["artifact.uploaded"] != 2 || types["artifact.overwritten"] != 1 || types["artifact.deleted"] != 1 ||
		types["release.created"] != 1 {
		t.Fatalf("repository webhooks got %v", types)
	}
	globalEvents := globalHook.wait(t, 6)
	gtypes := map[string]int{}
	for _, ev := range globalEvents {
		gtypes[fmt.Sprint(ev["event"])]++
		if ev["event"] == "user.disabled" {
			if d := ev["data"].(map[string]any); d["username"] != "leaver" {
				t.Errorf("user.disabled data: %v", d)
			}
		}
	}
	if gtypes["user.disabled"] != 1 || gtypes["release.created"] != 1 || gtypes["artifact.uploaded"] != 2 {
		t.Fatalf("the global webhook got %v", gtypes)
	}

	// A download blocked by the vulnerability gate.
	feed := osvZip(t, osvRecord("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "lodash", "HIGH", "4.17.21"))
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=npm", string(feed), admin)
	uploadPkg(t, a, "libs", "lodash/4.17.20/lodash.tgz", "pkg:npm/lodash@4.17.20", nil)
	mustDo(t, 403, "GET", b+"/generic/libs/lodash/4.17.20/lodash.tgz", "", nil)
	var blocked map[string]any
	for _, ev := range repoHook.wait(t, 7) {
		if ev["event"] == "download.blocked" {
			blocked = ev
		}
	}
	if blocked == nil {
		t.Fatal("no download.blocked event")
	}
	if d := blocked["data"].(map[string]any); blocked["repository"] != "libs" || d["path"] != "lodash/4.17.20/lodash.tgz" ||
		d["severity"] != "high" || !strings.Contains(fmt.Sprint(d["advisories"]), "CVE-2021-23337") {
		t.Fatalf("download.blocked: %v", blocked)
	}

	// The delivery log, through the repository and through the global route; neither returns the secret.
	for _, u := range []string{
		a + "/api/v1/repositories/libs/webhooks/" + strconv.FormatInt(hook.ID, 10) + "/deliveries",
		b + "/api/v1/webhooks/" + strconv.FormatInt(hook.ID, 10) + "/deliveries",
	} {
		var log struct {
			Deliveries []struct {
				ID         int64
				State      string
				DeliveryID string
			}
		}
		r := mustDo(t, 200, "GET", u, "", admin)
		r.json(t, &log)
		if len(log.Deliveries) < 5 || bytes.Contains(r.body, []byte(hookSecret)) {
			t.Fatalf("delivery log %s: %s", u, r.body)
		}
		for _, d := range log.Deliveries {
			if d.State != "succeeded" && d.State != "running" && d.State != "pending" {
				t.Errorf("delivery %d is %s", d.ID, d.State)
			}
		}
	}
	for _, u := range []string{a + "/api/v1/webhooks", a + "/api/v1/repositories/libs/webhooks",
		a + "/api/v1/webhooks/" + strconv.FormatInt(hook.ID, 10)} {
		if r := mustDo(t, 200, "GET", u, "", admin); bytes.Contains(r.body, []byte(hookSecret)) ||
			bytes.Contains(r.body, []byte(`"secret"`)) || bytes.Contains(r.body, []byte("v1:")) {
			t.Fatalf("GET %s returns a secret: %s", u, r.body)
		}
	}
	// The repository's route does not reach another repository's webhook.
	mustDo(t, 404, "GET", a+"/api/v1/repositories/product/webhooks/"+strconv.FormatInt(hook.ID, 10), "", admin)

	// Redelivery of the first delivery.
	var first struct{ Deliveries []struct{ ID int64 } }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/libs/webhooks/"+strconv.FormatInt(hook.ID, 10)+"/deliveries?limit=500", "", admin).json(t, &first)
	oldest := first.Deliveries[len(first.Deliveries)-1].ID
	mustDo(t, 202, "POST", a+"/api/v1/repositories/libs/webhooks/"+strconv.FormatInt(hook.ID, 10)+"/deliveries/"+
		strconv.FormatInt(oldest, 10)+"/redeliver", "", admin)
	again := repoHook.wait(t, 8)
	if again[len(again)-1]["id"] != repoEvents[0]["id"] && again[len(again)-2]["id"] != repoEvents[0]["id"] {
		t.Errorf("the redelivery does not repeat the first event")
	}

	// Updates and deletes are audited, without the secret or the URL's query.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/libs/webhooks/"+strconv.FormatInt(hook.ID, 10),
		`{"url":"`+repoHook.srv.URL+`/libs?token=query-token","events":["*"],"secret":"rotated-`+hookSecret+`"}`, admin)
	mustDo(t, 204, "DELETE", a+"/api/v1/repositories/libs/webhooks/"+strconv.FormatInt(hook.ID, 10), "", admin)
	audit := mustDo(t, 200, "GET", a+"/api/v1/audit?action=webhook", "", admin)
	for _, action := range []string{"webhook.create", "webhook.update", "webhook.delete", "webhook.redeliver"} {
		if !bytes.Contains(audit.body, []byte(action)) {
			t.Errorf("audit log has no %s", action)
		}
	}
	if bytes.Contains(audit.body, []byte(hookSecret)) || bytes.Contains(audit.body, []byte("query-token")) {
		t.Fatalf("the audit log holds a secret or the URL's query: %s", audit.body)
	}
}
