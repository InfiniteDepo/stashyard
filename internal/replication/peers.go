// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Peer is another site that replicates repositories from this one.
type Peer struct {
	ID          int64      `json:"-"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	CreatedBy   string     `json:"createdBy"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastContact *time.Time `json:"lastContactAt,omitempty"`
	// Repositories are the repositories with replication enabled that grant the peer (local.replication.peers).
	Repositories []string `json:"repositories"`
	// Cursors say how far the peer has read each repository's feed, when Get fills them in.
	Cursors []Cursor `json:"cursors,omitempty"`
}

// Cursor is how far a peer has read one repository's feed.
type Cursor struct {
	Repository string `json:"repository"`
	// AckedSeq is the cursor the peer last reported; Behind counts the repository's rows after it.
	AckedSeq int64 `json:"ackedSeq"`
	Behind   int64 `json:"behind"`
	// FloorSeq is the lowest cursor the peer may still send: rows up to it were deleted by retention.
	FloorSeq  int64     `json:"floorSeq"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// PeerInput creates a peer.
type PeerInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

const peerColumns = `p.id, p.name, p.description, p.created_by, p.created_at, p.last_contact_at,
	ARRAY(SELECT r.name FROM repositories r WHERE r.kind = 'local' AND r.replication_home IS NULL
		AND r.config #>> '{local,replication,enabled}' = 'true'
		AND coalesce(r.config #> '{local,replication,peers}', '[]'::jsonb) ? p.name ORDER BY r.name)`

func scanPeer(row pgx.Row) (*Peer, error) {
	var p Peer
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.CreatedBy, &p.CreatedAt, &p.LastContact, &p.Repositories)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w peer", ErrNotFound)
	}
	return &p, err
}

// CreatePeer adds a peer site.
func (s *Service) CreatePeer(ctx context.Context, in PeerInput, by string) (*Peer, error) {
	if !repo.PeerNameRE.MatchString(in.Name) {
		return nil, invalid("a peer name is 1-63 characters of a-z, 0-9 and '-', starting with a letter or digit")
	}
	if len(in.Description) > 500 || strings.ContainsAny(in.Description, "\x00") {
		return nil, invalid("description must be at most 500 characters")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO replication_peers (name, description, created_by) VALUES ($1, $2, $3)`,
		in.Name, in.Description, by)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return nil, ErrExists
	}
	if err != nil {
		return nil, err
	}
	return s.Peer(ctx, in.Name)
}

// Peers returns every peer, by name.
func (s *Service) Peers(ctx context.Context) ([]*Peer, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+peerColumns+" FROM replication_peers p ORDER BY p.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Peer{}
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Peer returns a peer with its cursors.
func (s *Service) Peer(ctx context.Context, name string) (*Peer, error) {
	p, err := scanPeer(s.pool.QueryRow(ctx, "SELECT "+peerColumns+" FROM replication_peers p WHERE p.name = $1", name))
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT coalesce(r.name, (SELECT f.repository FROM replication_feed f
			WHERE f.repository_uid = c.repository_uid AND f.seq IS NOT NULL ORDER BY f.seq DESC LIMIT 1), c.repository_uid::text),
			c.acked_seq, (SELECT count(*) FROM replication_feed f WHERE f.repository_uid = c.repository_uid
				AND f.seq > c.acked_seq), c.floor_seq, c.updated_at
		FROM replication_peer_cursors c LEFT JOIN repositories r ON r.uid = c.repository_uid
		WHERE c.peer_id = $1 ORDER BY 1`, p.ID)
	if err != nil {
		return nil, err
	}
	p.Cursors, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Cursor])
	return p, err
}

// DeletePeer removes a peer with its keys and cursors: its keys stop working at once. A peer that is the home of a
// repository replicated here cannot be deleted.
func (s *Service) DeletePeer(ctx context.Context, name string) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM replication_peers WHERE name = $1", name)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return fmt.Errorf("%w: peer %s is the home of repositories replicated here", httpx.ErrConflict, name)
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w peer", ErrNotFound)
	}
	return nil
}

// Key is a peer's replication key, without its secret.
type Key struct {
	ID         int64      `json:"id"`
	Peer       string     `json:"peer"`
	Name       string     `json:"name"`
	Hint       string     `json:"hint"`
	CreatedBy  string     `json:"createdBy"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	LastUsedIP string     `json:"lastUsedIp,omitempty"`

	peerID int64
}

// KeyInput creates a key.
type KeyInput struct {
	Name string `json:"name"`
	// ExpiresIn, if set, makes the key stop working after this long (e.g. "90d").
	ExpiresIn *iam.Duration `json:"expiresIn"`
}

//nolint:gosec // G101: column names, not credentials.
const keyColumns = `k.id, p.name, k.name, k.hint, k.created_by, k.created_at, k.expires_at, k.last_used_at,
	coalesce(k.last_used_ip, ''), k.peer_id`

func scanKey(row pgx.Row) (*Key, error) {
	var k Key
	err := row.Scan(&k.ID, &k.Peer, &k.Name, &k.Hint, &k.CreatedBy, &k.CreatedAt, &k.ExpiresAt, &k.LastUsedAt,
		&k.LastUsedIP, &k.peerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w key", ErrNotFound)
	}
	return &k, err
}

// keyHint is the part of a secret shown in lists to recognise a key: the prefix and up to 6 more characters. A
// refused secret can be anything a client sent: it may be short, and only letters, digits, '-' and '_' are kept.
func keyHint(secret string) string {
	rest := strings.TrimPrefix(secret, iam.ReplicationKeyPrefix)
	var b strings.Builder
	b.WriteString(iam.ReplicationKeyPrefix)
	for i := 0; i < len(rest) && i < 6; i++ {
		switch c := rest[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('?')
		}
	}
	return b.String() + "…"
}

// CreateKey creates a replication key for a peer and returns its secret, which is not stored and cannot be shown
// again. A peer can have several keys, so a key is replaced without a gap: create the new one, switch the peer to
// it, revoke the old one.
func (s *Service) CreateKey(ctx context.Context, peer string, in KeyInput, by string) (string, *Key, error) {
	if in.Name == "" {
		in.Name = peer
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 128 || strings.ContainsAny(in.Name, "\r\n\x00") {
		return "", nil, invalid("a replication key needs a name of 1-128 bytes on one line")
	}
	var expires *time.Time
	if in.ExpiresIn != nil {
		if *in.ExpiresIn <= 0 {
			return "", nil, invalid("expiresIn must be positive")
		}
		t := time.Now().Add(time.Duration(*in.ExpiresIn))
		expires = &t
	}
	secret, hash := iam.NewSecret(iam.ReplicationKeyPrefix)
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO replication_keys (peer_id, name, hash, hint, created_by, expires_at)
		SELECT id, $2, $3, $4, $5, $6 FROM replication_peers WHERE name = $1 RETURNING id`,
		peer, in.Name, hash, keyHint(secret), by, expires).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, fmt.Errorf("%w peer", ErrNotFound)
	}
	if err != nil {
		return "", nil, err
	}
	k, err := scanKey(s.pool.QueryRow(ctx, "SELECT "+keyColumns+
		" FROM replication_keys k JOIN replication_peers p ON p.id = k.peer_id WHERE k.id = $1", id))
	return secret, k, err
}

// Keys returns a peer's keys, newest first.
func (s *Service) Keys(ctx context.Context, peer string) ([]*Key, error) {
	if _, err := s.Peer(ctx, peer); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, "SELECT "+keyColumns+` FROM replication_keys k JOIN replication_peers p ON p.id = k.peer_id
		WHERE p.name = $1 ORDER BY k.created_at DESC, k.id DESC`, peer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Key{}
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// DeleteKey revokes a peer's key; it stops working on every node at once. It returns the key revoked.
func (s *Service) DeleteKey(ctx context.Context, peer string, id int64) (*Key, error) {
	k, err := scanKey(s.pool.QueryRow(ctx, `WITH d AS (DELETE FROM replication_keys k USING replication_peers p
			WHERE k.peer_id = p.id AND p.name = $1 AND k.id = $2 RETURNING k.*, p.name AS peer_name)
		SELECT id, peer_name, name, hint, created_by, created_at, expires_at, last_used_at, coalesce(last_used_ip, ''),
			peer_id FROM d`, peer, id))
	return k, err
}

// resolveKey returns the key with this secret, if it exists and has not expired.
func (s *Service) resolveKey(ctx context.Context, secret string) (*Key, error) {
	k, err := scanKey(s.pool.QueryRow(ctx, "SELECT "+keyColumns+` FROM replication_keys k
		JOIN replication_peers p ON p.id = k.peer_id
		WHERE k.hash = $1 AND (k.expires_at IS NULL OR k.expires_at > now())`, iam.Hash(secret)))
	if err != nil {
		return nil, err
	}
	return k, nil
}

// recordUse notes that k was used from ip: at most once a minute, unless the address changed. It returns whether
// the address is new for the key (a use the caller audits).
func (s *Service) recordUse(ctx context.Context, k *Key, ip string) (newAddress bool) {
	if k.LastUsedAt != nil && time.Since(*k.LastUsedAt) < time.Minute && k.LastUsedIP == ip {
		return false
	}
	ctx, cancel := bg(ctx)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `UPDATE replication_keys SET last_used_at = now(), last_used_ip = $2 WHERE id = $1`,
		k.ID, ip); err != nil {
		s.log.Warn("replication: record key use", "err", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE replication_peers SET last_contact_at = now() WHERE id = $1
		AND (last_contact_at IS NULL OR last_contact_at < now() - interval '1 minute')`, k.peerID); err != nil {
		s.log.Warn("replication: record peer contact", "err", err)
	}
	return k.LastUsedIP != ip
}
