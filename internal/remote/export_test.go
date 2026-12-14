// SPDX-License-Identifier: Apache-2.0

package remote

import "time"

// Clock is the time source of rate-limit waits.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

// SetClock replaces f's clock (before f is used).
func SetClock(f *Fetcher, c Clock) { f.clock = c }

// Gates returns the number of rate-limit gates f keeps.
func Gates(f *Fetcher) int {
	f.gates.mu.Lock()
	defer f.gates.mu.Unlock()
	return len(f.gates.hosts)
}

// Waiting returns the number of flights waiting for a rate limit.
func Waiting(f *Fetcher) int64 {
	f.gates.mu.Lock()
	defer f.gates.mu.Unlock()
	return int64(f.gates.slots)
}
