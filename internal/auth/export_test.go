// SPDX-License-Identifier: Apache-2.0

package auth

import "time"

// FullPasswordChecks counts the password checks not answered from the credential cache.
func (s *Service) FullPasswordChecks() int64 { return s.fullChecks.Load() }

// SetNow sets the clock of the credential and directory caches.
func (s *Service) SetNow(now func() time.Time) {
	s.now = now
	if s.creds != nil {
		s.creds.now = now
	}
}
