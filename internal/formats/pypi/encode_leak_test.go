// SPDX-License-Identifier: Apache-2.0

package pypi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestEncodeErrorWithheld: a document that does not encode is a 500 that does not name Go types; the log does.
func TestEncodeErrorWithheld(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	writeJSON(w, r, "application/json", make(chan int))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "chan int") ||
		!strings.Contains(logs.String(), "chan int") {
		t.Errorf("%d %q, log %s", w.Code, w.Body, logs.String())
	}
}
