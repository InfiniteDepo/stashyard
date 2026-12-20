// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (t *Target) validate() error {
	if !nameRE.MatchString(t.Name) {
		return invalid("permission target name %q must be 1-128 characters of a-z, 0-9, '.', '_' and '-'", t.Name)
	}
	if t.Name == "new" { // the portal's page for a new target
		return invalid("permission target name %q is reserved", t.Name)
	}
	if t.Repositories == nil {
		t.Repositories = []string{}
	}
	if len(t.Repositories) == 0 && len(t.Builds) == 0 {
		return invalid("a permission target needs at least one repository or build name or pattern")
	}
	if len(t.Repositories) == 0 && len(t.Paths) > 0 {
		return invalid("paths limit a target's repositories; this target has none")
	}
	for _, p := range slices.Concat(t.Repositories, t.Paths, t.Builds) {
		if p == "" || len(p) > 1024 {
			return invalid("repository, path and build patterns must be 1-1024 bytes")
		}
	}
	if t.Paths == nil {
		t.Paths = []string{}
	}
	if t.Builds == nil {
		t.Builds = []string{}
	}
	if t.Grants == nil {
		t.Grants = []Grant{}
	}
	seen := map[string]bool{}
	for i := range t.Grants {
		g := &t.Grants[i]
		set := 0
		for _, ok := range []bool{g.User != "", g.Group != "", g.Everyone} {
			if ok {
				set++
			}
		}
		if set != 1 {
			return invalid("each grant names exactly one user or group, or sets everyone")
		}
		key := "u:" + strings.ToLower(g.User) + "g:" + g.Group
		if g.Everyone {
			key = "everyone"
		}
		if seen[key] {
			if g.Everyone {
				return invalid("everyone is granted twice")
			}
			return invalid("user or group %q is granted twice", g.User+g.Group)
		}
		seen[key] = true
		if len(g.Actions) == 0 {
			return invalid("each grant needs at least one action")
		}
		for _, a := range g.Actions {
			if !ValidAction(a) {
				return invalid("unknown action %q (want one of %v)", a, Actions)
			}
		}
	}
	return nil
}

// CreateTarget creates a permission target.
func (s *Store) CreateTarget(ctx context.Context, t *Target) (*Target, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO permission_targets (name, repositories, paths, builds)
			VALUES ($1, $2, $3, $4) RETURNING id`, t.Name, t.Repositories, t.Paths, t.Builds).Scan(&t.ID)
		if isUniqueViolation(err) {
			return fmt.Errorf("permission target %s %w", t.Name, ErrExists)
		}
		if err != nil {
			return err
		}
		if err := writeGrants(ctx, tx, t); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetTarget(ctx, t.Name)
}

func writeGrants(ctx context.Context, tx pgx.Tx, t *Target) error {
	if _, err := tx.Exec(ctx, "DELETE FROM permission_grants WHERE target_id = $1", t.ID); err != nil {
		return err
	}
	for _, g := range t.Grants {
		var (
			userID, groupID *int64
			id              int64
			err             error
		)
		switch {
		case g.Everyone:
		case g.User != "":
			err = tx.QueryRow(ctx, "SELECT id FROM users WHERE username = $1", strings.ToLower(g.User)).Scan(&id)
			userID = &id
		default:
			err = tx.QueryRow(ctx, "SELECT id FROM groups WHERE name = $1", g.Group).Scan(&id)
			groupID = &id
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return invalid("user or group %q does not exist", g.User+g.Group)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO permission_grants (target_id, user_id, group_id, everyone, actions)
			VALUES ($1, $2, $3, $4, $5)`, t.ID, userID, groupID, g.Everyone, g.Actions); err != nil {
			return err
		}
	}
	return nil
}

// GetTarget returns a permission target by name.
func (s *Store) GetTarget(ctx context.Context, name string) (*Target, error) {
	all, err := s.listTargets(ctx, name)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("permission target %w", ErrNotFound)
	}
	return all[0], nil
}

// ListTargets returns every permission target by name.
func (s *Store) ListTargets(ctx context.Context) ([]*Target, error) { return s.listTargets(ctx, "") }

func (s *Store) listTargets(ctx context.Context, name string) ([]*Target, error) {
	rows, err := s.pool.Query(ctx, `SELECT t.id, t.name, t.repositories, t.paths, t.builds, t.created_at, t.updated_at,
			g.actions, g.user_id, g.group_id, coalesce(g.everyone, false), coalesce(u.username, ''),
			coalesce(gr.name, '')
		FROM permission_targets t
		LEFT JOIN permission_grants g ON g.target_id = t.id
		LEFT JOIN users u ON u.id = g.user_id
		LEFT JOIN groups gr ON gr.id = g.group_id
		WHERE $1 = '' OR t.name = $1
		ORDER BY t.name, g.everyone DESC, u.username NULLS LAST, gr.name`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Target
	for rows.Next() {
		var (
			t               Target
			actions         []Action
			userID, groupID *int64
			everyone        bool
			user, group     string
		)
		if err := rows.Scan(&t.ID, &t.Name, &t.Repositories, &t.Paths, &t.Builds, &t.CreatedAt, &t.UpdatedAt,
			&actions, &userID, &groupID, &everyone, &user, &group); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != t.ID {
			t.Grants = []Grant{}
			out = append(out, &t)
		}
		if actions != nil {
			cur := out[len(out)-1]
			g := Grant{User: user, Group: group, Everyone: everyone, Actions: actions}
			if userID != nil {
				g.userID = *userID
			}
			if groupID != nil {
				g.groupID = *groupID
			}
			cur.Grants = append(cur.Grants, g)
		}
	}
	if out == nil {
		out = []*Target{}
	}
	return out, rows.Err()
}

// UpdateTarget replaces a permission target's repositories, paths, builds and grants.
func (s *Store) UpdateTarget(ctx context.Context, name string, t *Target) (*Target, error) {
	t.Name = name
	if err := t.validate(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE permission_targets SET repositories = $2, paths = $3, builds = $4,
			updated_at = now() WHERE name = $1 RETURNING id`, name, t.Repositories, t.Paths, t.Builds).Scan(&t.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("permission target %w", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if err := writeGrants(ctx, tx, t); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetTarget(ctx, name)
}

// DeleteTarget removes a permission target.
func (s *Store) DeleteTarget(ctx context.Context, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM permission_targets WHERE name = $1", name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("permission target %w", ErrNotFound)
		}
		return s.changed(ctx, tx)
	})
}
