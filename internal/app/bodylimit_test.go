// SPDX-License-Identifier: Apache-2.0

package app

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestLimitAPIBodies: an API request's body is cut at maxAPIBody, failing the read past it, except on the endpoints
// that bound larger bodies themselves; other paths (uploads) are left to their own limits.
func TestLimitAPIBodies(t *testing.T) {
	var read int
	var readErr error
	h := limitAPIBodies(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		read, readErr = int(n), err
	}))
	for _, c := range []struct {
		method, path string
		size         int
		capped       bool
	}{
		{"POST", "/api/v1/repositories", maxAPIBody + 1, true},
		{"PUT", "/api/v1/settings", maxAPIBody + 1, true},
		{"POST", "/scim/v2/Users", maxAPIBody + 1, true},
		{"POST", "/api/v1/repositories", maxAPIBody, false},
		{"POST", "/api/v1/builds", maxAPIBody + 1, false},
		{"POST", "/api/v1/vulnerabilities/import", maxAPIBody + 1, false},
		{"GET", "/api/v1/builds", maxAPIBody + 1, true},
		{"PUT", "/generic/files/big.bin", maxAPIBody + 1, false},
		{"PUT", "/artifactory/files/big.bin", maxAPIBody + 1, false},
	} {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(strings.Repeat("x", c.size)))
		h.ServeHTTP(httptest.NewRecorder(), r)
		var tooLarge *http.MaxBytesError
		if got := errors.As(readErr, &tooLarge); got != c.capped || !c.capped && (readErr != nil || read != c.size) {
			t.Errorf("%s %s with %d bytes: read %d, %v", c.method, c.path, c.size, read, readErr)
		}
	}
}
