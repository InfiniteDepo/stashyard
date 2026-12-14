// SPDX-License-Identifier: Apache-2.0

package repo

// SetLoaded runs f whenever Get has read from the database, before it caches what it read.
func (s *Store) SetLoaded(f func()) { s.loaded = f }
