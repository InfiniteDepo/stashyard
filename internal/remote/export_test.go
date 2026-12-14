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
