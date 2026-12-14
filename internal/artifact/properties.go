// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Property limits.
const (
	// MaxProperties is the most properties one artifact may have.
	MaxProperties = 64
	// MaxPropertyValue is the longest value, in bytes.
	MaxPropertyValue = 1024
)

// ErrInvalidProperty is returned for a property key or value outside the limits.
var ErrInvalidProperty = errors.New("invalid property")

// propertyKeyRE matches a property key: 1-128 characters of letters, digits, '.', '_', ':' and '-', starting with a
// letter or digit.
var propertyKeyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ValidateProperties checks a set of properties: at most MaxProperties, keys matching propertyKeyRE, values of at
// most MaxPropertyValue bytes of UTF-8 without control characters.
func ValidateProperties(props map[string]string) error {
	if len(props) > MaxProperties {
		return fmt.Errorf("%w: an artifact has at most %d properties", ErrInvalidProperty, MaxProperties)
	}
	for k, v := range props {
		if err := ValidatePropertyKey(k); err != nil {
			return err
		}
		if len(v) > MaxPropertyValue || !utf8.ValidString(v) || strings.ContainsFunc(v, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}) {
			return fmt.Errorf("%w: the value of %q must be at most %d bytes of text without control characters",
				ErrInvalidProperty, k, MaxPropertyValue)
		}
	}
	return nil
}

// ValidatePropertyKey checks one property key.
func ValidatePropertyKey(k string) error {
	if !propertyKeyRE.MatchString(k) {
		return fmt.Errorf("%w: key %q must be 1-128 characters of letters, digits, '.', '_', ':' and '-', "+
			"starting with a letter or digit", ErrInvalidProperty, k)
	}
	return nil
}

// deployPropertiesKey is the context key of WithDeployProperties.
type deployPropertiesKey struct{}

// WithDeployProperties returns a context under which Put and Link give the artifact they create or replace exactly
// these properties, in the transaction that writes the artifact, so the file and its properties commit together
// (the Artifactory-compatible API's matrix parameters, ADR 0020). Validate them first: an invalid set fails the
// write. Storing the same file again, which changes nothing, still sets them. Without it, Put and Link treat
// properties as they always do.
func WithDeployProperties(ctx context.Context, props map[string]string) context.Context {
	return context.WithValue(ctx, deployPropertiesKey{}, maps.Clone(props))
}

// deployProperties returns the properties of WithDeployProperties, if any.
func deployProperties(ctx context.Context) (map[string]string, bool) {
	props, ok := ctx.Value(deployPropertiesKey{}).(map[string]string)
	return props, ok
}

// replaceProperties sets the properties of the artifact id to props, in tx.
func replaceProperties(ctx context.Context, tx pgx.Tx, id int64, props map[string]string) error {
	if err := ValidateProperties(props); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM artifact_properties WHERE artifact_id = $1", id); err != nil {
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(props)) {
		if _, err := tx.Exec(ctx, "INSERT INTO artifact_properties (artifact_id, key, value) VALUES ($1, $2, $3)",
			id, k, props[k]); err != nil {
			return err
		}
	}
	return nil
}

// Properties returns the properties of the artifact with this id; an empty map if it has none.
func (s *Store) Properties(ctx context.Context, artifactID int64) (map[string]string, error) {
	rows, err := s.q.Query(ctx, "SELECT key, value FROM artifact_properties WHERE artifact_id = $1", artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// PropertyChange is what SetProperties changed: keys added or given a new value, and keys removed.
type PropertyChange struct {
	Set     map[string]string `json:"set"`
	Removed []string          `json:"removed"`
}

// Empty reports whether nothing changed.
func (c PropertyChange) Empty() bool { return len(c.Set) == 0 && len(c.Removed) == 0 }

// SetProperties replaces the properties of the artifact at path with props and returns what changed. The artifact
// row is locked for the change, so concurrent edits apply one after the other.
func (s *Store) SetProperties(ctx context.Context, repoID int64, path string, props map[string]string) (PropertyChange, error) {
	return s.changeProperties(ctx, repoID, path, func(map[string]string) map[string]string { return props })
}

// MergeProperties sets the keys of set and removes the keys in remove, leaving other properties as they are, and
// returns what changed.
func (s *Store) MergeProperties(ctx context.Context, repoID int64, path string, set map[string]string, remove []string) (PropertyChange, error) {
	for _, k := range remove {
		if err := ValidatePropertyKey(k); err != nil {
			return PropertyChange{}, err
		}
	}
	return s.changeProperties(ctx, repoID, path, func(old map[string]string) map[string]string {
		next := maps.Clone(old)
		for _, k := range remove {
			delete(next, k)
		}
		maps.Copy(next, set)
		return next
	})
}

func (s *Store) changeProperties(ctx context.Context, repoID int64, path string,
	next func(old map[string]string) map[string]string) (PropertyChange, error) {
	var change PropertyChange
	err := pgx.BeginFunc(ctx, s.q, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 FOR UPDATE",
			repoID, path).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		if err != nil {
			return err
		}
		old, err := s.With(tx).Properties(ctx, id)
		if err != nil {
			return err
		}
		props := next(old)
		if err := ValidateProperties(props); err != nil {
			return err
		}
		change = diffProperties(old, props)
		if len(change.Removed) > 0 {
			if _, err := tx.Exec(ctx, "DELETE FROM artifact_properties WHERE artifact_id = $1 AND key = ANY($2)",
				id, change.Removed); err != nil {
				return err
			}
		}
		for _, k := range slices.Sorted(maps.Keys(change.Set)) {
			if _, err := tx.Exec(ctx, `INSERT INTO artifact_properties (artifact_id, key, value) VALUES ($1, $2, $3)
				ON CONFLICT (artifact_id, key) DO UPDATE SET value = excluded.value`, id, k, change.Set[k]); err != nil {
				return err
			}
		}
		if change.Empty() {
			return nil
		}
		return s.updatedInTx(ctx, tx, repoID, path)
	})
	return change, err
}

func diffProperties(old, next map[string]string) PropertyChange {
	c := PropertyChange{Set: map[string]string{}, Removed: []string{}}
	for k, v := range next {
		if ov, ok := old[k]; !ok || ov != v {
			c.Set[k] = v
		}
	}
	for k := range old {
		if _, ok := next[k]; !ok {
			c.Removed = append(c.Removed, k)
		}
	}
	slices.Sort(c.Removed)
	return c
}

// PropertySet is the properties of one artifact, for listings and exports.
type PropertySet struct {
	Path       string            `json:"path"`
	Properties map[string]string `json:"properties"`
}

// ListProperties returns up to limit artifacts of a repository that have properties, with their properties,
// ordered by path, after the path `after`. readable, if not nil, keeps only the paths it accepts; rows it rejects
// are skipped inside the store, so the page (and the cursor a caller derives from its last entry) holds nothing
// about them. more reports whether rows remain after the page.
func (s *Store) ListProperties(ctx context.Context, repoID int64, after string, limit int, readable func(string) bool) (sets []PropertySet, more bool, err error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	sets = []PropertySet{}
	for {
		rows, err := s.q.Query(ctx, `SELECT a.path, jsonb_object_agg(p.key, p.value) FROM artifacts a
			JOIN artifact_properties p ON p.artifact_id = a.id
			WHERE a.repository_id = $1 AND a.path > $2
			GROUP BY a.id, a.path ORDER BY a.path LIMIT $3`, repoID, after, limit+1)
		if err != nil {
			return nil, false, err
		}
		n := 0
		for rows.Next() {
			var ps PropertySet
			if err := rows.Scan(&ps.Path, &ps.Properties); err != nil {
				rows.Close()
				return nil, false, err
			}
			n++
			after = ps.Path
			if readable != nil && !readable(ps.Path) {
				continue
			}
			if len(sets) == limit {
				rows.Close()
				return sets, true, nil
			}
			sets = append(sets, ps)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, false, err
		}
		if n <= limit {
			return sets, false, nil
		}
	}
}

// PropertyMatch selects artifacts by a property in Search: the key with this value, or with any value if Any.
type PropertyMatch struct {
	Key   string
	Value string
	Any   bool
}

// ParsePropertyMatch parses "key=value" (that value) or "key" (any value).
func ParsePropertyMatch(s string) (PropertyMatch, error) {
	k, v, ok := strings.Cut(s, "=")
	if err := ValidatePropertyKey(k); err != nil {
		return PropertyMatch{}, err
	}
	if len(v) > MaxPropertyValue {
		return PropertyMatch{}, fmt.Errorf("%w: a value is at most %d bytes", ErrInvalidProperty, MaxPropertyValue)
	}
	return PropertyMatch{Key: k, Value: v, Any: !ok}, nil
}
