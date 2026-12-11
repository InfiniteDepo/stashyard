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
	sub := req("https://cdn.registry.example.org/b")
	if err := checkRedirect(sub, []*http.Request{start}); err != nil || sub.Header.Get("Authorization") != "" {
		t.Errorf("other host: %v, credentials kept", err)
	}
	if err := checkRedirect(req("http://192.0.2.1/x"), []*http.Request{req("http://registry.example.org/a")}); err != nil {
		t.Errorf("http to http: %v", err)
	}
}
