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
	if l := g.SCIM; l != nil {
		if !ProviderNameRE.MatchString(l.Provider) {
			return invalid("scim.provider must name an OIDC or SAML provider (1-32 characters of a-z, 0-9 and '-')")
		}
		if err := validSCIMDisplayName(l.DisplayName); err != nil {
			return err
		}
	}
	return nil
}

// validSCIMDisplayName checks a SCIM group's displayName.
func validSCIMDisplayName(n string) error {
	if strings.TrimSpace(n) == "" || len(n) > 512 || strings.ContainsAny(n, "\r\n\x00") {
		return invalid("a SCIM group's displayName must be a single line of 1-512 bytes")
	}
	return nil
}

// SourceSSO is the membership source (group_members.sources) of the group claims of a member's last sign-in.
// Members an admin or configuration as code added have the source SourceLocal, and those a SCIM client added
// SCIMSource(provider). A member stays in a group while any source has them there.
const SourceSSO = "sso"

// SCIMSource is the membership source of a provider's SCIM client.
func SCIMSource(provider string) string { return "scim:" + provider }

// addSource is the ON CONFLICT (group_id, user_id) update that adds the source in param to an existing membership.
func addSource(param string) string {
	return "CASE WHEN " + param + " = ANY(group_members.sources) THEN group_members.sources ELSE group_members.sources || " +
		param + "::text END"
}

// removeSource takes src from the memberships whose col ("user_id" or "group_id") is id, deleting those it was the
// last source of. extra, if set, further limits the rows ("AND ...", with $3 its one argument).
func removeSource(ctx context.Context, tx pgx.Tx, col string, id int64, src string, extra ...any) error {
	cond := ""
	args := []any{id, src}
	if len(extra) == 2 {
		cond = " " + extra[0].(string)
		args = append(args, extra[1])
	}
	if _, err := tx.Exec(ctx, "DELETE FROM group_members WHERE "+col+" = $1 AND sources = ARRAY[$2::text]"+cond, args...); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE group_members SET sources = array_remove(sources, $2) WHERE "+col+
		" = $1 AND $2 = ANY(sources)"+cond, args...)
	return err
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
		members, err := lockMembers(ctx, tx, g.Members)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO groups (name, description, external_names, token_max_lifetime, token_default_lifetime)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`, g.Name, g.Description, g.ExternalNames, interval(g.TokenMaxLifetime),
			interval(g.TokenDefaultLifetime)).Scan(&g.ID)
		if isUniqueViolation(err) {
			return fmt.Errorf("group %s %w", g.Name, ErrExists)
		}
		if err != nil {
			return err
		}
		if err := setMembers(ctx, tx, g.ID, members); err != nil {
			return err
		}
		if g.SCIM != nil {
			if err := linkGroup(ctx, tx, g.ID, *g.SCIM); err != nil {
				return err
			}
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetGroup(ctx, g.Name)
}

// lockMembers resolves the usernames of a group's manual members to user ids and locks those users FOR KEY SHARE
// until the end of tx (lockSCIMMembers), so none of them is merged away (deleted) before their memberships are
// written: a user merged away while this waited resolves to the user they were merged into. The caller takes this
// before it locks the group, as a merge holds the user it deletes, then the group (its memberships move).
func lockMembers(ctx context.Context, tx pgx.Tx, members []string) ([]int64, error) {
	ids := make([]int64, 0, len(members))
	for _, m := range members {
		var uid int64
		err := tx.QueryRow(ctx, "SELECT id FROM users WHERE username = $1", strings.ToLower(m)).Scan(&uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, invalid("user %q does not exist", m)
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, uid)
	}
	ch := SCIMGroupChange{Add: ids}
	if err := lockSCIMMembers(ctx, tx, &ch); err != nil {
		return nil, err
	}
	return ch.Add, nil
}

// errMemberChanged is the error of a membership write that names a user deleted since lockMembers resolved them.
var errMemberChanged = fmt.Errorf("a member changed while the group was saved; reload and retry: %w", ErrInUse)

// setMembers makes ids the group's manual members. The caller holds lockMembers.
func setMembers(ctx context.Context, tx pgx.Tx, groupID int64, ids []int64) error {
	if err := removeSource(ctx, tx, "group_id", groupID, SourceLocal, "AND NOT (user_id = ANY($3))", ids); err != nil {
		return err
	}
	for _, uid := range ids {
		_, err := tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{local}')
			ON CONFLICT (group_id, user_id) DO UPDATE SET sources = `+addSource("$3"), groupID, uid, SourceLocal)
		if isForeignKeyViolation(err) {
			return errMemberChanged
		}
		if err != nil {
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
		WHERE m.group_id = g.id AND 'local' = ANY(m.sources)), '{}'),
	coalesce((SELECT array_agg(u.username ORDER BY u.username) FROM group_members m JOIN users u ON u.id = m.user_id
		WHERE m.group_id = g.id AND 'sso' = ANY(m.sources)), '{}'),
	coalesce((SELECT array_agg(u.username ORDER BY u.username) FROM group_members m JOIN users u ON u.id = m.user_id
		WHERE m.group_id = g.id AND EXISTS (SELECT 1 FROM unnest(m.sources) src WHERE src LIKE 'scim:%')), '{}'),
	g.scim_provider, coalesce(g.scim_display_name, ''), coalesce(g.scim_external_id, ''), g.scim_created`

func scanGroup(row pgx.Row) (*Group, error) {
	var (
		g             Group
		secs, defSecs *int64
		scimProvider  *string
		link          GroupSCIM
	)
	err := row.Scan(&g.ID, &g.Name, &g.Description, &g.ExternalNames, &secs, &defSecs, &g.CreatedAt, &g.UpdatedAt,
		&g.Members, &g.SSOMembers, &g.SCIMMembers, &scimProvider, &link.DisplayName, &link.ExternalID, &link.Created)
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
	if scimProvider != nil {
		link.Provider = *scimProvider
		g.SCIM = &link
	}
	if len(g.SCIMMembers) == 0 {
		g.SCIMMembers = nil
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

// UpdateGroup replaces a group's description, external names, token policy and manual members, and links it to a
// SCIM group if g.SCIM is set (an unset g.SCIM keeps the link). The description of a group SCIM created is the
// SCIM client's to change.
func (s *Store) UpdateGroup(ctx context.Context, name string, g *Group) (*Group, error) {
	g.Name = name
	if err := g.validate(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The members first, then the group, as a merge locks them (SCIMUpdateGroup). The group is locked FOR NO KEY
		// UPDATE, which a merge's move of memberships into it (the foreign key's KEY SHARE) does not wait for. With a
		// SCIM link, which may update its key columns (linkGroup), it is locked FOR UPDATE here, before any
		// membership is written: taken later, that lock would wait for a merge moving a membership into the group,
		// while the merge's delete of the merged user waits for a membership this update removed (a deadlock).
		members, err := lockMembers(ctx, tx, g.Members)
		if err != nil {
			return err
		}
		lock := "FOR NO KEY UPDATE"
		if g.SCIM != nil {
			lock = "FOR UPDATE"
		}
		var (
			desc     string
			created  bool
			provider *string
		)
		err = tx.QueryRow(ctx, `SELECT id, description, scim_created, scim_provider FROM groups WHERE name = $1 `+lock,
			name).Scan(&g.ID, &desc, &created, &provider)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("group %w", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if created && desc != g.Description {
			return invalid("group %s was created by the SCIM client of provider %s, which manages its description", name, *provider)
		}
		if _, err := tx.Exec(ctx, `UPDATE groups SET description = $2, external_names = $3, token_max_lifetime = $4,
			token_default_lifetime = $5, updated_at = now() WHERE id = $1`, g.ID, g.Description,
			g.ExternalNames, interval(g.TokenMaxLifetime), interval(g.TokenDefaultLifetime)); err != nil {
			return err
		}
		if err := setMembers(ctx, tx, g.ID, members); err != nil {
			return err
		}
		if g.SCIM != nil {
			if err := linkGroup(ctx, tx, g.ID, *g.SCIM); err != nil {
				return err
			}
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetGroup(ctx, name)
}

// DeleteGroup removes a group. A group that owns service accounts cannot be deleted, nor can one a SCIM client
// created (delete it at the identity provider, or unlink it first).
func (s *Store) DeleteGroup(ctx context.Context, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var provider *string
		err := tx.QueryRow(ctx, "SELECT scim_provider FROM groups WHERE name = $1 AND scim_created", name).Scan(&provider)
		if err == nil {
			return fmt.Errorf("group %s was created by the SCIM client of provider %s: delete it at the identity provider, "+
				"or unlink it from SCIM first: %w", name, *provider, ErrInUse)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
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
