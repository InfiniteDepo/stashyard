// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"sync"
	"time"
)

// Refused keys are audited at most once per client address per refusalWindow, so that requests with made-up keys
// cannot flood the audit log; stashyard_replication_requests_total{peer=""} counts every refusal.
const (
	refusalWindow = time.Minute
	// refusalAddresses bounds the addresses remembered: past it, refusals from new addresses are counted but not
	// audited until the window has passed for some of the others.
	refusalAddresses = 10000
)

// refusals decides which key refusals to audit.
type refusals struct {
	mu   sync.Mutex
	now  func() time.Time
	seen map[string]*refusal
}

type refusal struct {
	at         time.Time // when the last audited refusal from the address was
	suppressed int       // refusals from it since, not audited
}

func newRefusals() *refusals { return &refusals{now: time.Now, seen: map[string]*refusal{}} }

// audit reports whether a refusal from ip is audited, and how many refusals from it were not since the last one
// that was.
func (r *refusals) audit(ip string) (ok bool, suppressed int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if e := r.seen[ip]; e != nil {
		if now.Sub(e.at) < refusalWindow {
			e.suppressed++
			return false, 0
		}
		suppressed = e.suppressed
		e.at, e.suppressed = now, 0
		return true, suppressed
	}
	if len(r.seen) >= refusalAddresses {
		for k, e := range r.seen {
			if now.Sub(e.at) >= refusalWindow {
				delete(r.seen, k)
			}
		}
		if len(r.seen) >= refusalAddresses {
			return false, 0
		}
	}
	r.seen[ip] = &refusal{at: now}
	return true, 0
}
