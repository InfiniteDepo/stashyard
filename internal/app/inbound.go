// SPDX-License-Identifier: Apache-2.0

package app

import (
	"net/http"
	"time"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/ratelimit"
)

// inFlightWait is how long a request waits for a free slot under server.maxInFlight before it is answered 503.
const inFlightWait = 2 * time.Second

// limitInbound applies the node-wide request limits, both off by default: a request rate per client address
// (server.requestRate, 429 past it) and a cap on requests handled at once (server.maxInFlight, 503 past it, after
// a short wait). They run before authentication, so a refused request costs little. The health probes are never
// limited, nor are metrics: a load balancer and monitoring must see the node's state even while it sheds load.
func (a *App) limitInbound(h http.Handler) http.Handler {
	rate := ratelimit.New(float64(a.Config.Server.RequestRate.PerSecond), a.Config.Server.RequestRate.Burst)
	slots := ratelimit.NewSlots(a.Config.Server.MaxInFlight, inFlightWait)
	if rate == nil && slots == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || r.URL.Path == "/metrics" {
			h.ServeHTTP(w, r)
			return
		}
		if ok, wait := rate.Allow(a.Auth.ClientKey(r)); !ok {
			httpx.Error(w, a.Log, &ratelimit.Error{Status: http.StatusTooManyRequests, RetryAfter: wait,
				Msg: "too many requests from this address; retry later"})
			return
		}
		release, err := slots.Acquire(r.Context(), "requests")
		if err != nil {
			httpx.Error(w, a.Log, err)
			return
		}
		defer release()
		h.ServeHTTP(w, r)
	})
}
