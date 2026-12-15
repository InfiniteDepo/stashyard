// SPDX-License-Identifier: Apache-2.0

package repo

import "time"

// SetLoaded runs f whenever Get has read a definition from the database, before it caches it.
func (s *Store) SetLoaded(f func()) { s.loaded = f }

// SetNamesLoaded runs f whenever the set of names has been read, before it is kept.
func (s *Store) SetNamesLoaded(f func()) { s.namesLoaded = f }

// SetNamesReading runs f whenever a load of the set of names starts its query.
func (s *Store) SetNamesReading(f func()) { s.namesReading = f }

// SetNamesErr makes reading the set of names fail with what f returns (nil: read it).
func (s *Store) SetNamesErr(f func() error) { s.namesErr = f }

// NameCount is the number of names in the set the store holds, or -1 when it holds none.
func (s *Store) NameCount() int {
	if set := s.names.Load(); set != nil {
		return len(set.names)
	}
	return -1
}

// SetNamesBackoff sets how long Get leaves the set of names alone after reading it failed, until the returned
// function restores it.
func SetNamesBackoff(d time.Duration) (restore func()) {
	old := namesBackoff
	namesBackoff = d
	return func() { namesBackoff = old }
}
