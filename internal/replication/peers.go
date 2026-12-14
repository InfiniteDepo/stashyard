// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"errors"
	"fmt"
	neturl "net/url"
	"regexp"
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
	// URL is the peer's base URL, for the repositories replicated here whose home it is (local.replica).
	URL string `json:"url,omitempty"`
	// CACert is the certificate (PEM) trusted for the peer's URL instead of the system's roots: the home's own
	// self-signed certificate or the CA that issued it. CertSHA256 pins, in addition, the certificate the URL must
	// present: the SHA-256 of its DER, in hex.
	CACert     string `json:"caCert,omitempty"`
	CertSHA256 string `json:"certSha256,omitempty"`
	// HasKey says a replication key to pull from the peer is stored. It is sealed and never returned.
	HasKey bool `json:"hasKey"`
	// Replicas are the repositories here that replicate from the peer.
	Replicas []string `json:"replicas"`
	// HasLinkKey says this site holds a link key for the peer, and LinkKeyRotating that it also holds the next one
	// (a rotation is under way). Link keys are sealed and never returned, except LinkKey once, when this site made it.
	HasLinkKey      bool `json:"hasLinkKey"`
	LinkKeyRotating bool `json:"linkKeyRotating"`
	// LinkKey is a link key this site just made for the peer (creating it, or rotating), shown only in that response:
	// enter it at the peer.
	LinkKey string `json:"linkKey,omitempty"`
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

// PeerInput creates or replaces a peer.
type PeerInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// URL, Key, CACert and CertSHA256 are for a peer that is the home of repositories replicated here: its base
	// URL, the replication key (syr_...) it made for this site, optionally the certificate (PEM) to trust for the
	// URL instead of the system's roots (the home's self-signed certificate, or its CA), and optionally the SHA-256
	// (hex) of the certificate the URL must present. The certificate is verified as usual, its name included, and
	// the pin is checked in addition. Replacing a peer without a key keeps the stored one while the URL stays the
	// same.
	URL        string `json:"url,omitempty"`
	Key        string `json:"key,omitempty"`
	CACert     string `json:"caCert,omitempty"`
	CertSHA256 string `json:"certSha256,omitempty"`
	// LinkKey is the link key the pair of sites shares (base64 of 32 bytes), as the other site showed it. Without
	// one, creating a peer that has no url (one that replicates from this site) makes a link key and returns it once.
	// Given for a peer that holds another link key, it becomes the next link key (a rotation).
	LinkKey string `json:"linkKey,omitempty"`
}

var certRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// peerConnection is what connection validated: the values to store.
type peerConnection struct {
	url, cert, caCert, sealed *string
}

// maxCACert bounds a peer's CA certificate (PEM).
const maxCACert = 64 << 10

// connection validates a peer's URL, key, CA certificate and pin, and seals the key: the values to store.
func (s *Service) connection(in *PeerInput) (pc peerConnection, err error) {
	in.CertSHA256 = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(in.CertSHA256), ":", ""))
	in.CACert = strings.TrimSpace(in.CACert)
	in.URL = strings.TrimRight(strings.TrimSpace(in.URL), "/")
	if in.URL == "" {
		if in.Key != "" || in.CertSHA256 != "" || in.CACert != "" {
			return pc, invalid("key, caCert and certSha256 need the peer's url")
		}
		return pc, nil
	}
	u, perr := neturl.Parse(in.URL)
	switch {
	case perr != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return pc, invalid("url must be the peer's base URL, such as https://registry.example.org")
	case u.Scheme != "https" && (u.Scheme != "http" || !s.opts.AllowInsecureHTTP):
		return pc, invalid("url must be https (replication.allowInsecureHTTP allows http, for tests)")
	}
	if in.CertSHA256 != "" && !certRE.MatchString(in.CertSHA256) {
		return pc, invalid("certSha256 must be the SHA-256 of the peer's certificate: 64 hex digits (32 bytes)")
	}
	if in.CACert != "" {
		if len(in.CACert) > maxCACert {
			return pc, invalid("caCert must be at most %d bytes of PEM", maxCACert)
		}
		if _, err := certPool(in.CACert); err != nil {
			return pc, invalid("caCert: %v", err)
		}
		pc.caCert = &in.CACert
	}
	pc.url = &in.URL
	if in.CertSHA256 != "" {
		pc.cert = &in.CertSHA256
	}
	if in.Key != "" {
		if !strings.HasPrefix(in.Key, iam.ReplicationKeyPrefix) || len(in.Key) > 256 || strings.ContainsAny(in.Key, " \r\n\t") {
			return pc, invalid("key must be a replication key the peer made for this site (syr_...)")
		}
		box := s.repos.Box()
		if !box.Enabled() {
			return pc, invalid("storing a peer's replication key needs a secrets key (secrets.key)")
		}
		v, err := box.Seal(in.Key)
		if err != nil {
			return pc, err
		}
		pc.sealed = &v
	}
	return pc, nil
}

const peerColumns = `p.id, p.name, p.description, p.created_by, p.created_at, p.last_contact_at,
	ARRAY(SELECT r.name FROM repositories r WHERE r.kind = 'local' AND r.replication_home IS NULL
		AND r.config #>> '{local,replication,enabled}' = 'true'
		AND coalesce(r.config #> '{local,replication,peers}', '[]'::jsonb) ? p.name ORDER BY r.name),
	coalesce(p.url, ''), coalesce(p.ca_cert, ''), coalesce(p.cert_sha256, ''), p.sealed_key IS NOT NULL,
	ARRAY(SELECT r.name FROM repositories r WHERE r.replication_home = p.id ORDER BY r.name),
	p.sealed_link_key IS NOT NULL, p.sealed_next_link_key IS NOT NULL`

func scanPeer(row pgx.Row) (*Peer, error) {
	var p Peer
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.CreatedBy, &p.CreatedAt, &p.LastContact, &p.Repositories,
		&p.URL, &p.CACert, &p.CertSHA256, &p.HasKey, &p.Replicas, &p.HasLinkKey, &p.LinkKeyRotating)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w peer", ErrNotFound)
	}
	return &p, err
}

// CreatePeer adds a peer site. A peer without a url or link key (one that replicates from this site) gets a new link
// key, returned once in Peer.LinkKey.
func (s *Service) CreatePeer(ctx context.Context, in PeerInput, by string) (*Peer, error) {
	return s.createPeer(ctx, in, by, true)
}

func (s *Service) createPeer(ctx context.Context, in PeerInput, by string, makeLinkKey bool) (*Peer, error) {
	if !repo.PeerNameRE.MatchString(in.Name) {
		return nil, invalid("a peer name is 1-63 characters of a-z, 0-9 and '-', starting with a letter or digit")
	}
	if len(in.Description) > 500 || strings.ContainsAny(in.Description, "\x00") {
		return nil, invalid("description must be at most 500 characters")
	}
	pc, err := s.connection(&in)
	if err != nil {
		return nil, err
	}
	made := ""
	if in.LinkKey == "" && pc.url == nil && makeLinkKey {
		made = newLinkKey()
		in.LinkKey = made
	}
	var sealedLink *string
	if in.LinkKey != "" {
		if sealedLink, err = s.sealLinkKey(in.LinkKey); err != nil {
			return nil, err
		}
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO replication_peers (name, description, created_by, url, cert_sha256, sealed_key,
			sealed_link_key, ca_cert)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, in.Name, in.Description, by, pc.url, pc.cert, pc.sealed, sealedLink,
		pc.caCert)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return nil, ErrExists
	}
	if err != nil {
		return nil, err
	}
	p, err := s.Peer(ctx, in.Name)
	if p != nil {
		p.LinkKey = made
	}
	return p, err
}

// sealLinkKey checks a link key as entered and seals it with the secrets key.
func (s *Service) sealLinkKey(v string) (*string, error) {
	k, err := parseLinkKey(v)
	if err != nil {
		return nil, err
	}
	box := s.repos.Box()
	if !box.Enabled() {
		return nil, invalid("storing a link key needs a secrets key (secrets.key)")
	}
	sealed, err := box.Seal(k)
	if err != nil {
		return nil, err
	}
	return &sealed, nil
}

// PutPeer creates the peer, or replaces its description and connection (URL, key, pinned certificate). A replacement
// without a key keeps the stored key while the URL stays the same; one without a URL removes the connection, which
// a peer that is the home of replicas here cannot lose. A link key is set as SetLinkKey does; a created peer without
// one gets a new link key (returned once) only if makeLinkKey is set. It reports whether the peer was created.
func (s *Service) PutPeer(ctx context.Context, in PeerInput, by string, makeLinkKey bool) (*Peer, bool, error) {
	if _, err := s.Peer(ctx, in.Name); errors.Is(err, ErrNotFound) {
		p, err := s.createPeer(ctx, in, by, makeLinkKey)
		if !errors.Is(err, ErrExists) {
			return p, err == nil, err
		}
	} else if err != nil {
		return nil, false, err
	}
	if len(in.Description) > 500 || strings.ContainsAny(in.Description, "\x00") {
		return nil, false, invalid("description must be at most 500 characters")
	}
	pc, err := s.connection(&in)
	if err != nil {
		return nil, false, err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE replication_peers SET description = $2, cert_sha256 = $4, ca_cert = $6,
			updated_at = now(),
			sealed_key = CASE WHEN $5::text IS NOT NULL THEN $5 WHEN url IS NOT DISTINCT FROM $3 THEN sealed_key END,
			url = $3
		WHERE name = $1 AND ($3::text IS NOT NULL OR NOT EXISTS (
			SELECT 1 FROM repositories r WHERE r.replication_home = replication_peers.id))`,
		in.Name, in.Description, pc.url, pc.cert, pc.sealed, pc.caCert)
	if err != nil {
		return nil, false, err
	}
	if tag.RowsAffected() == 0 {
		return nil, false, fmt.Errorf("%w: peer %s is the home of repositories replicated here: it needs its url",
			httpx.ErrConflict, in.Name)
	}
	if in.LinkKey != "" {
		if _, _, err := s.SetLinkKey(ctx, in.Name, in.LinkKey); err != nil {
			return nil, false, err
		}
	}
	s.KickPuller()
	p, err := s.Peer(ctx, in.Name)
	return p, false, err
}

// Link key changes, as SetLinkKey, RotateLinkKey and FinishLinkKey report them.
const (
	LinkKeyUnchanged = "unchanged" // the peer holds the key already, as its current or next link key
	LinkKeySet       = "set"       // the peer had no link key: the key is its link key
	LinkKeyNext      = "next"      // the peer holds another link key: the key is its next one (a rotation)
	LinkKeyFinished  = "finished"  // the next link key became the current one
)

// SetLinkKey stores a link key the other site showed: the peer's link key if it has none, else its next one. It
// reports which (LinkKeyUnchanged when the peer holds the key already).
func (s *Service) SetLinkKey(ctx context.Context, peer, key string) (string, *Peer, error) {
	k, err := parseLinkKey(key)
	if err != nil {
		return "", nil, err
	}
	return s.storeLinkKey(ctx, peer, k)
}

// RotateLinkKey makes a new link key for the peer and stores it as the next one (or as the link key, if the peer has
// none); it returns the key, which is shown only here. This site keeps sealing with the current link key until
// FinishLinkKey, so the peer can take the new key in the meantime: a replica tries the current key, then the next.
func (s *Service) RotateLinkKey(ctx context.Context, peer string) (string, string, *Peer, error) {
	k := newLinkKey()
	change, p, err := s.storeLinkKey(ctx, peer, k)
	if err != nil {
		return "", "", nil, err
	}
	return k, change, p, nil
}

func (s *Service) storeLinkKey(ctx context.Context, peer, key string) (string, *Peer, error) {
	box := s.repos.Box()
	if !box.Enabled() {
		return "", nil, invalid("storing a link key needs a secrets key (secrets.key)")
	}
	var id int64
	var cur, next string
	err := s.pool.QueryRow(ctx, `SELECT id, coalesce(sealed_link_key, ''), coalesce(sealed_next_link_key, '')
		FROM replication_peers WHERE name = $1`, peer).Scan(&id, &cur, &next)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, fmt.Errorf("%w peer", ErrNotFound)
	}
	if err != nil {
		return "", nil, err
	}
	for _, sealed := range []string{cur, next} {
		if sealed == "" {
			continue
		}
		if v, err := box.Open(sealed); err == nil && v == key {
			p, err := s.Peer(ctx, peer)
			return LinkKeyUnchanged, p, err
		}
	}
	sealed, err := box.Seal(key)
	if err != nil {
		return "", nil, err
	}
	change, col := LinkKeySet, "sealed_link_key"
	if cur != "" {
		change, col = LinkKeyNext, "sealed_next_link_key"
	}
	// The keys read must still be the stored ones, so two changes at once cannot both win.
	tag, err := s.pool.Exec(ctx, `UPDATE replication_peers SET `+col+` = $2, updated_at = now()
		WHERE id = $1 AND coalesce(sealed_link_key, '') = $3 AND coalesce(sealed_next_link_key, '') = $4`,
		id, sealed, cur, next)
	if err != nil {
		return "", nil, err
	}
	if tag.RowsAffected() == 0 {
		return "", nil, fmt.Errorf("%w: the link keys of peer %s changed meanwhile; try again", httpx.ErrConflict, peer)
	}
	s.KickPuller()
	p, err := s.Peer(ctx, peer)
	return change, p, err
}

// FinishLinkKey ends a rotation: the next link key becomes the current one, and the previous key is forgotten. At
// the home, finish once every replica site holds the new key; a replica finishes by itself once the home seals with
// the new key.
func (s *Service) FinishLinkKey(ctx context.Context, peer string) (*Peer, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE replication_peers SET sealed_link_key = sealed_next_link_key,
		sealed_next_link_key = NULL, updated_at = now() WHERE name = $1 AND sealed_next_link_key IS NOT NULL`, peer)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.Peer(ctx, peer); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: peer %s has no next link key: rotate first", httpx.ErrConflict, peer)
	}
	s.KickPuller()
	return s.Peer(ctx, peer)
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
