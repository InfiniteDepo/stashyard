// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"math"
	"net/http"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/auth"
)

// Default rate of api/search/* (ADR 0020 "Rate limiting"). It is set so that a JFrog CLI download or search spec of
// many patterns, which sends one AQL query per pattern in quick succession, fits in the burst. The limit of every
// request under the prefix (artifactory.rate) is off unless set: one service account of a CI system makes all its
// downloads with one key. The node-wide limits (server.maxConnections, and the optional server.requestRate and
// server.maxInFlight) bound what one client takes across every API.
const (
	defaultSearchRate  = 50
	defaultSearchBurst = 100
)

// rateKey names the caller a bucket belongs to: the API key, else the user, else the client address. A request
// whose credentials do not resolve counts against its address, so failing credentials are limited too.
func (h *Handler) rateKey(r *http.Request) string {
	p, err := h.opts.Auth.Principal(r)
	switch {
	case err != nil || p == nil || p.Anonymous():
	case p.Token != nil:
		return "key:" + strconv.FormatInt(p.Token.ID, 10)
	case p.User != nil:
		return "user:" + strconv.FormatInt(p.User.ID, 10)
	case p.Method == auth.MethodBootstrap:
		return "bootstrap"
	}
	return "ip:" + h.opts.Auth.ClientKey(r) // an IPv6 client's whole prefix (server.clientIPv6PrefixBits)
}

// limited applies the rate limits to r. Over a limit, it answers 429 with Retry-After and reports true.
func (h *Handler) limited(w http.ResponseWriter, r *http.Request, search bool) bool {
	if h.rate == nil && h.searchRate == nil {
		return false
	}
	key := h.rateKey(r)
	ok, wait := h.rate.Allow(key)
	if ok && search {
		ok, wait = h.searchRate.Allow(key)
	}
	if ok {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	writeError(w, http.StatusTooManyRequests, "too many requests")
	return true
}

// orDefault returns n, or def when n is zero.
func orDefault(n, def int) int {
	if n == 0 {
		return def
	}
	return n
}
