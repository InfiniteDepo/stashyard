// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

func jsonEncode(w io.Writer, v any) error { return json.NewEncoder(w).Encode(v) }

// caller resolves the caller only to refuse bad credentials: these endpoints answer anyone, but a client checking
// its configuration (jf c add, then jf rt ping) must learn that its key is wrong.
func (h *Handler) caller(w http.ResponseWriter, r *http.Request) bool {
	if _, err := h.opts.Auth.Principal(r); err != nil {
		h.fail(w, err)
		return false
	}
	return true
}

// ping is GET api/system/ping: "OK" as text/plain.
func (h *Handler) ping(w http.ResponseWriter, r *http.Request, _ string) {
	if !h.caller(w, r) {
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, "OK")
}

// Version is the body of GET api/system/version, in the shape jfrog-client-go reads.
type Version struct {
	Version  string   `json:"version"`
	Revision string   `json:"revision"`
	Addons   []string `json:"addons"`
	License  string   `json:"license"`
}

// version is GET api/system/version: artifactory.version, which clients compare against to pick features (multipart
// upload from 7.82.2, which uploads/config then turns off).
func (h *Handler) version(w http.ResponseWriter, r *http.Request, _ string) {
	if !h.caller(w, r) {
		return
	}
	httpx.JSON(w, http.StatusOK, Version{Version: h.opts.Version, Revision: "stashyard-" + buildinfo.Version,
		Addons: []string{}, License: ""})
}

// uploadsConfig is GET api/v1/uploads/config: multipart upload is not supported, so the JFrog CLI sends every file
// in one request.
func (h *Handler) uploadsConfig(w http.ResponseWriter, r *http.Request, _ string) {
	if !h.caller(w, r) {
		return
	}
	httpx.JSON(w, http.StatusOK, struct {
		Supported bool `json:"supported"`
	}{false})
}
