// SPDX-License-Identifier: Apache-2.0

package auth

// FullPasswordChecks counts the password checks not answered from the credential cache.
func (s *Service) FullPasswordChecks() int64 { return s.fullChecks.Load() }
