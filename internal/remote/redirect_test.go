// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"errors"
	"net/http"
	"testing"
)

func TestCheckRedirect(t *testing.T) {
	req := func(u string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, u, nil)
		r.Header.Set("Authorization", "Basic dTpw")
		return r
	}
	start := req("https://registry.example.org/a")
	if err := checkRedirect(req("http://registry.example.org/b"), []*http.Request{start}); !errors.Is(err, ErrUpstream) {
		t.Errorf("https to http allowed: %v", err)
	}
	same := req("https://registry.example.org/b")
	if err := checkRedirect(same, []*http.Request{start}); err != nil || same.Header.Get("Authorization") == "" {
		t.Errorf("same host: %v, credentials %q", err, same.Header.Get("Authorization"))
	}
	sub := req("https://192.0.2.5/b")
	if err := checkRedirect(sub, []*http.Request{start}); err != nil || sub.Header.Get("Authorization") != "" {
		t.Errorf("other host: %v, credentials kept", err)
	}
	if err := checkRedirect(req("http://192.0.2.1/x"), []*http.Request{req("http://registry.example.org/a")}); err != nil {
		t.Errorf("http to http: %v", err)
	}
	for _, internal := range []string{"http://127.0.0.1/x", "http://169.254.169.254/latest", "http://100.64.0.1/x", "http://[64:ff9b::a00:1]/x"} {
		if err := checkRedirect(req(internal), []*http.Request{req("http://registry.example.org/a")}); !errors.Is(err, ErrUpstream) {
			t.Errorf("redirect to %s allowed: %v", internal, err)
		}
	}
	if err := checkRedirect(req("http://127.0.0.1:2/x"), []*http.Request{req("http://127.0.0.1:1/a")}); err != nil {
		t.Errorf("redirect on the upstream's own host: %v", err)
	}
	// An internal upstream may redirect to internal object storage.
	if err := checkRedirect(req("http://10.0.0.9:9000/bucket/x"), []*http.Request{req("http://10.0.0.5/a")}); err != nil {
		t.Errorf("internal upstream to internal storage: %v", err)
	}
	// So may a public upstream, to a host the remote lists in fileHosts.
	hop := req("http://10.0.0.9:9000/bucket/x")
	hop = hop.WithContext(withRedirectHosts(hop.Context(), []string{"10.0.0.9:9000"}))
	if err := checkRedirect(hop, []*http.Request{req("http://192.0.2.1/a")}); err != nil {
		t.Errorf("redirect to a fileHosts host: %v", err)
	}
	if err := checkRedirect(req("http://10.0.0.9:9000/bucket/x"), []*http.Request{req("http://192.0.2.1/a")}); !errors.Is(err, ErrUpstream) {
		t.Errorf("public upstream to an unlisted internal host allowed: %v", err)
	}
}
