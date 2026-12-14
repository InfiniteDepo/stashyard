// SPDX-License-Identifier: Apache-2.0

package iam

// ClearPolicy exposes clearPolicy to tests.
func (s *Store) ClearPolicy() { s.clearPolicy() }

// SetPolicyHook runs fn after the policy snapshot is loaded and before it is cached.
func SetPolicyHook(fn func()) { policyLoaded = fn }

// SetSCIMUserReadHook runs fn before a user, or their groups, is read by SCIM id outside a transaction.
func SetSCIMUserReadHook(fn func()) { scimUserRead = fn }
