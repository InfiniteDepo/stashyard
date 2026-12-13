// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (g *Group) validate() error {
	if !nameRE.MatchString(g.Name) {
		return invalid("group name %q must be 1-128 characters of a-z, 0-9, '.', '_' and '-'", g.Name)
	}
	if len(g.Description) > 1024 {
		return invalid("description is longer than 1024 bytes")
	}
	for _, e := range g.ExternalNames {
		if e == "" || len(e) > 512 {
			return invalid("externalNames entries must be 1-512 bytes")
		}
	}
	if g.TokenMaxLifetime != nil && *g.TokenMaxLifetime <= 0 {
		return invalid("tokenMaxLifetime must be positive")
	}
	if g.TokenDefaultLifetime != nil && *g.TokenDefaultLifetime <= 0 {
		return invalid("tokenDefaultLifetime must be positive")
	}
	if g.TokenDefaultLifetime != nil && g.TokenMaxLifetime != nil && *g.TokenDefaultLifetime > *g.TokenMaxLifetime {
		return invalid("tokenDefaultLifetime must not exceed tokenMaxLifetime")
	}
	if g.ExternalNames == nil {
		g.ExternalNames = []string{}
	}
	return nil
}

func interval(d *Duration) *time.Duration {
	if d == nil {
		return nil
	}
	v := time.Duration(*d)
	return &v
}

// CreateGroup creates a group with its manual members.
func (s *Store) CreateGroup(ctx context.Context, g *Group) (*Group, error) {
	if err := g.validate(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO groups (name, description, external_names, token_max_lifetime, token_default_lifetime)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`, g.Name, g.Description, g.ExternalNames, interval(g.TokenMaxLifetime),
			interval(g.TokenDefaultLifetime)).Scan(&g.ID)
		if isUniqueViolation(err) {
			return fmt.Errorf("group %s %w", g.Name, ErrExists)
		}
		if err != nil {
			return err
		}
		if err := setMembers(ctx, tx, g.ID, g.Members); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetGroup(ctx, g.Name)
}

func setMembers(ctx context.Context, tx pgx.Tx, groupID int64, members []string) error {
	if _, err := tx.Exec(ctx, "DELETE FROM group_members WHERE group_id = $1 AND origin = 'manual'", groupID); err != nil {
		return err
	}
	for _, m := range members {
		var uid int64
		err := tx.QueryRow(ctx, "SELECT id FROM users WHERE username = $1", strings.ToLower(m)).Scan(&uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return invalid("user %q does not exist", m)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id, origin) VALUES ($1, $2, 'manual')
			ON CONFLICT (group_id, user_id) DO UPDATE SET origin = 'manual'`, groupID, uid); err != nil {
			return err
		}
	}
	return nil
}

const groupColumns = `g.id, g.name, g.description, g.external_names,
	CASE WHEN g.token_max_lifetime IS NULL THEN NULL ELSE extract(epoch FROM g.token_max_lifetime)::bigint END,
	CASE WHEN g.token_default_lifetime IS NULL THEN NULL ELSE extract(epoch FROM g.token_default_lifetime)::bigint END,
	g.created_at, g.updated_at,
	coalesce((SELECT array_agg(u.username ORDER BY u.username) FROM group_members m JOIN users u ON u.id = m.user_id
		WHERE m.group_id = g.id AND m.origin = 'manual'), '{}'),
	coalesce((SELECT array_agg(u.username ORDER BY u.username) FROM group_members m JOIN users u ON u.id = m.user_id
		WHERE m.group_id = g.id AND m.origin = 'sso'), '{}')`

func scanGroup(row pgx.Row) (*Group, error) {
	var (
		g             Group
		secs, defSecs *int64
	)
	err := row.Scan(&g.ID, &g.Name, &g.Description, &g.ExternalNames, &secs, &defSecs, &g.CreatedAt, &g.UpdatedAt,
		&g.Members, &g.SSOMembers)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("group %w", ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	if secs != nil {
		d := Duration(time.Duration(*secs) * time.Second)
		g.TokenMaxLifetime = &d
	}
	if defSecs != nil {
		d := Duration(time.Duration(*defSecs) * time.Second)
		g.TokenDefaultLifetime = &d
	}
	return &g, nil
}

// GetGroup returns a group by name.
func (s *Store) GetGroup(ctx context.Context, name string) (*Group, error) {
	return scanGroup(s.pool.QueryRow(ctx, "SELECT "+groupColumns+" FROM groups g WHERE g.name = $1", name))
}

// ListGroups returns every group by name.
func (s *Store) ListGroups(ctx context.Context) ([]*Group, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+groupColumns+" FROM groups g ORDER BY g.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// UpdateGroup replaces a group's description, external names, token policy and manual members.
func (s *Store) UpdateGroup(ctx context.Context, name string, g *Group) (*Group, error) {
	g.Name = name
	if err := g.validate(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE groups SET description = $2, external_names = $3, token_max_lifetime = $4,
			token_default_lifetime = $5, updated_at = now() WHERE name = $1 RETURNING id`, name, g.Description,
			g.ExternalNames, interval(g.TokenMaxLifetime), interval(g.TokenDefaultLifetime)).Scan(&g.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("group %w", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if err := setMembers(ctx, tx, g.ID, g.Members); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetGroup(ctx, name)
}

// DeleteGroup removes a group. A group that owns service accounts cannot be deleted.
func (s *Store) DeleteGroup(ctx context.Context, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM groups WHERE name = $1", name)
		if isForeignKeyViolation(err) {
			return fmt.Errorf("group %s owns service accounts: %w", name, ErrInUse)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("group %w", ErrNotFound)
		}
		return s.changed(ctx, tx)
	})
}

// GroupIDs returns the ids of the user's groups.
func (s *Store) GroupIDs(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.pool.Query(ctx, "SELECT group_id FROM group_members WHERE user_id = $1", userID)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	slices.Sort(ids)
	return ids, err
}
