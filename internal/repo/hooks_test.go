// SPDX-License-Identifier: Apache-2.0

package repo

import "time"

// SetLoaded runs f whenever Get has read a definition from the database, before it caches it.
func (s *Store) SetLoaded(f func()) { s.loaded = f }

// SetNamesLoaded runs f whenever the set of names has been read, before it is kept.
func (s *Store) SetNamesLoaded(f func()) { s.namesLoaded = f }

// SetNamesErr makes reading the set of names fail with what f returns (nil: read it).
func (s *Store) SetNamesErr(f func() error) { s.namesErr = f }

// NameCount is the number of names in the set the store holds, or -1 when it holds none.
func (s *Store) NameCount() int {
	if set := s.names.Load(); set != nil {
		return len(set.names)
	}
	return -1
}

// SetNamesTTL sets how long a set of names is used, until the returned function restores it.
func SetNamesTTL(d time.Duration) (restore func()) {
	old := namesTTL
	namesTTL = d
	return func() { namesTTL = old }
}
