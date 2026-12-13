// SPDX-License-Identifier: Apache-2.0

package quota_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/infinitedepo/stashyard/internal/quota"
)

func TestCheck(t *testing.T) {
	l := &quota.Limits{SoftBytes: 80, HardBytes: 100, SoftArtifacts: 4, HardArtifacts: 5}
	for _, c := range []struct {
		name                   string
		u                      quota.Usage
		addBytes, addArtifacts int64
		limit                  string
	}{
		{"under", quota.Usage{Bytes: 100, Artifacts: 5}, 10, 1, ""}, // at a limit is allowed
		{"over bytes", quota.Usage{Bytes: 101, Artifacts: 1}, 1, 1, "bytes"},
		{"over artifacts", quota.Usage{Bytes: 10, Artifacts: 6}, 1, 1, "artifacts"},
		{"over bytes, shrinking", quota.Usage{Bytes: 150, Artifacts: 1}, -5, 0, ""},
		{"over bytes, same size", quota.Usage{Bytes: 150, Artifacts: 1}, 0, 0, ""},
		{"over artifacts, overwrite growing bytes under the limit", quota.Usage{Bytes: 50, Artifacts: 9}, 5, 0, ""},
	} {
		limit, err := l.Check(c.u, c.addBytes, c.addArtifacts)
		if limit != c.limit || (err != nil) != (c.limit != "") || (err != nil && !errors.Is(err, quota.ErrExceeded)) {
			t.Errorf("%s: Check = %q, %v; want %q", c.name, limit, err, c.limit)
		}
	}
	var none *quota.Limits
	if _, err := none.Check(quota.Usage{Bytes: 1 << 40}, 1, 1); err != nil {
		t.Errorf("no limits: %v", err)
	}
	if (&quota.Limits{HardBytes: 10}).Soft(quota.Usage{Bytes: 11}) != "" || l.Soft(quota.Usage{Bytes: 80, Artifacts: 4}) != "" ||
		l.Soft(quota.Usage{Bytes: 81}) == "" || l.Soft(quota.Usage{Artifacts: 5}) == "" {
		t.Error("Soft")
	}
}

func TestValidate(t *testing.T) {
	for _, bad := range []quota.Limits{{SoftBytes: -1}, {HardArtifacts: -1}, {SoftBytes: 11, HardBytes: 10},
		{SoftArtifacts: 3, HardArtifacts: 2}} {
		if bad.Validate() == nil {
			t.Errorf("%+v is valid", bad)
		}
	}
	for _, ok := range []quota.Limits{{}, {SoftBytes: 10}, {SoftBytes: 10, HardBytes: 10}, {SoftBytes: 99, HardArtifacts: 1}} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
}

func TestMiddleware(t *testing.T) {
	h := quota.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("warn") != "" {
			quota.Warn(r.Context(), "over the soft limit")
		}
		if r.URL.Query().Get("implicit") != "" {
			_, _ = w.Write([]byte("ok")) // no explicit WriteHeader
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	for _, c := range []struct {
		method, query string
		want          string
	}{
		{"PUT", "?warn=1", "over the soft limit"},
		{"POST", "?warn=1&implicit=1", "over the soft limit"},
		{"PUT", "", ""},
		{"GET", "?warn=1", ""}, // reads never upload, and are not wrapped
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, "/x"+c.query, nil))
		if got := rec.Header().Get(quota.WarningHeader); got != c.want {
			t.Errorf("%s %s: header %q, want %q", c.method, c.query, got, c.want)
		}
	}
	quota.Warn(t.Context(), "outside a request") // a no-op
}
