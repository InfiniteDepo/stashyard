// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBootstrap(t *testing.T) {
	b := Bootstrap{Token: "s3cret"}
	anon := httptest.NewRequest(http.MethodGet, "/", nil)
	bearer := httptest.NewRequest(http.MethodPut, "/", nil)
	bearer.Header.Set("Authorization", "Bearer s3cret")
	basic := httptest.NewRequest(http.MethodPut, "/", nil)
	basic.SetBasicAuth("admin", "s3cret")
	wrong := httptest.NewRequest(http.MethodPut, "/", nil)
	wrong.Header.Set("Authorization", "Bearer nope")

	if err := b.Authorize(anon, nil, Read); err != nil {
		t.Errorf("anonymous read: %v", err)
	}
	if err := b.Authorize(anon, nil, Deploy); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("anonymous deploy: %v", err)
	}
	if err := b.Authorize(bearer, nil, Deploy); err != nil {
		t.Errorf("bearer deploy: %v", err)
	}
	if err := b.Admin(basic); err != nil {
		t.Errorf("basic admin: %v", err)
	}
	if err := b.Authorize(wrong, nil, Delete); !errors.Is(err, ErrForbidden) {
		t.Errorf("wrong token: %v", err)
	}
	if err := (Bootstrap{}).Admin(bearer); !errors.Is(err, ErrForbidden) {
		t.Errorf("no token configured must deny: %v", err)
	}
}
