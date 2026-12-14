// SPDX-License-Identifier: Apache-2.0

package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/cache"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/secret"
)

// Topic is the notification topic for repository changes.
const Topic = "repo"

// vulnTopic is vuln.Topic (which imports this package), published when deleting a repository removes exceptions.
const vulnTopic = "vuln"

// cacheTTL bounds how stale a node's view of a repository can be if a notification is missed.
const cacheTTL = 30 * time.Second

// Store reads and writes repository definitions, caching them per node.
type Store struct {
	pool  *pgxpool.Pool
	box   *secret.Box
	cache *cache.Cache[*Repository]
	// names is the set of every repository's name, read in one query (the table is small) on first use and again
	// after every change: Get answers a name outside it with ErrNotFound without a database round trip, and keeps
	// nothing for it, so neither probing names nor how long an answer takes costs memory or reveals anything (ADR
	// 0020, "hidden repositories answer like missing ones"). nil until loaded, after a change, and when loading
	// failed: Get then reads the database for the name, so a load that fails never hides a repository.
	// Like a cached definition, a set is read again after cacheTTL, in case a notification was missed.
	names atomic.Pointer[nameSet]
	// namesMu serialises loading names and installing them against invalidations.
	namesMu sync.Mutex
	// gen counts invalidations. Get caches a definition, and a load installs a name set, only if no invalidation
	// happened since it started reading, so what was read just before a change was announced is never kept after it.
	gen atomic.Uint64
	// loads counts the definitions Get read from the database; nameLoads the name sets read.
	loads, nameLoads atomic.Int64
	// loaded and namesLoaded, if set (by tests), run after Get read a definition, and after a name set was read,
	// before either is kept; namesErr, if set, fails the reading of name sets.
	loaded, namesLoaded func()
	namesErr            func() error
	formatKnown         func(string) bool
	changed             ChangeHook
	nameCheck           NameCheck
}

// NameCheck sees every repository about to be created, in the transaction that creates it, and refuses a name that
// would clash with another way of naming repositories (the Artifactory-compatible API's aliases and <remote>-cache
// names) with an error wrapping ErrInvalid.
type NameCheck func(ctx context.Context, tx pgx.Tx, r *Repository) error

// SetNameCheck sets the check of new repositories' names. Call it before serving.
func (s *Store) SetNameCheck(c NameCheck) { s.nameCheck = c }

// ChangeHook sees every created, updated and deleted repository in the transaction that changes it (before the row
// is deleted, for a delete), so what it writes commits or rolls back with the change. An error rolls the change back.
// old is the definition before the change (nil for a create or a delete), cur the one after (nil for a delete).
type ChangeHook func(ctx context.Context, tx pgx.Tx, id int64, old, cur *Repository) error

// OnChange sets the hook that sees every repository change (the replication feed). Call it before serving.
func (s *Store) OnChange(h ChangeHook) { s.changed = h }

func (s *Store) hook(ctx context.Context, tx pgx.Tx, id int64, old, cur *Repository) error {
	if s.changed == nil {
		return nil
	}
	return s.changed(ctx, tx, id, old, cur)
}

// NewStore returns a Store. formatKnown reports whether a format is registered. If bus is non-nil, the store's
// cache is invalidated by changes made on any node.
func NewStore(pool *pgxpool.Pool, box *secret.Box, bus *notify.Bus, formatKnown func(string) bool) *Store {
	s := &Store{pool: pool, box: box, cache: cache.New[*Repository](cacheTTL), formatKnown: formatKnown}
	if bus != nil {
		// Virtual repositories embed member lists; dropping everything is simplest and changes are rare.
		bus.Subscribe(Topic, func(string) { s.invalidate() })
		bus.OnReset(s.invalidate)
	}
	return s
}

// invalidate drops this node's cached definitions and name set; the next Get reads the names again. Create, Update
// and Delete call it as soon as they commit, so the node that made a change sees it at once; the others call it on
// the change's notification (or when the notification connection was lost and some may have been missed).
func (s *Store) invalidate() {
	s.namesMu.Lock()
	defer s.namesMu.Unlock()
	s.gen.Add(1)
	s.names.Store(nil)
	s.cache.Clear()
}

// namesTTL is how long a set of names is used before it is read again, like a cached definition (a variable for
// tests).
var namesTTL = cacheTTL

// nameSet is a set of repository names and when it was read.
type nameSet struct {
	names map[string]struct{}
	read  time.Time
}

// current returns the set's names if it is set and not older than namesTTL.
func (n *nameSet) current() (map[string]struct{}, bool) {
	if n == nil || time.Since(n.read) > namesTTL {
		return nil, false
	}
	return n.names, true
}

// nameSet returns the set of repository names, reading it if needed; nil if it could not be read, or if a change
// was announced while it was read (the set read may be missing a repository created since).
func (s *Store) nameSet(ctx context.Context) map[string]struct{} {
	if set, ok := s.names.Load().current(); ok {
		return set
	}
	s.namesMu.Lock()
	if set, ok := s.names.Load().current(); ok { // another Get read it meanwhile
		s.namesMu.Unlock()
		return set
	}
	gen := s.gen.Load()
	s.namesMu.Unlock()
	s.nameLoads.Add(1)
	read := time.Now()
	set, err := s.readNames(ctx)
	if s.namesLoaded != nil {
		s.namesLoaded()
	}
	if err != nil {
		return nil
	}
	s.namesMu.Lock()
	defer s.namesMu.Unlock()
	if s.gen.Load() != gen {
		return nil
	}
	s.names.Store(&nameSet{names: set, read: read})
	return set
}

func (s *Store) readNames(ctx context.Context) (map[string]struct{}, error) {
	if s.namesErr != nil {
		if err := s.namesErr(); err != nil {
			return nil, err
		}
	}
	var names []string
	err := db.Retry(ctx, s.pool, func() error {
		rows, err := s.pool.Query(ctx, "SELECT name FROM repositories")
		if err != nil {
			return err
		}
		names, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, err
	}
	set := make(map[string]struct{}, len(names))
	for _, n := range names {
		set[n] = struct{}{}
	}
	return set, nil
}

// Loads returns how many definitions Get has read from the database (its cache misses), for tests and diagnostics.
func (s *Store) Loads() int64 { return s.loads.Load() }

// NameLoads returns how many times the set of repository names was read from the database.
func (s *Store) NameLoads() int64 { return s.nameLoads.Load() }

// Changed announces, in tx, that the row of the repository name changed outside Create, Update and Delete (a fence
// for a promotion): every node drops its cached definitions once tx commits. Call Forget on this node then.
func (s *Store) Changed(ctx context.Context, tx pgx.Tx, name string) error {
	return notify.Publish(ctx, tx, Topic, name)
}

// Forget drops this node's cached definitions.
func (s *Store) Forget() { s.invalidate() }

// Box returns the secret box used for upstream credentials.
func (s *Store) Box() *secret.Box { return s.box }

// Errors opening a remote's stored password. They are fixed text: neither the stored value nor the error opening it
// (which may quote part of the value) is ever wrapped, so nothing derived from a password reaches a log or a client.
var (
	ErrPasswordNoKey = errors.New("the remote's password cannot be decrypted: no master key is configured " +
		"(secrets.key, STASHYARD_SECRETS_KEY)")
	ErrPasswordUnknownKey = errors.New("the remote's password was sealed with a master key that is not configured; " +
		"add that key to secrets.previousKeys (STASHYARD_SECRETS_PREVIOUS_KEYS)")
	ErrPasswordUndecryptable = errors.New("the remote's password does not decrypt with the configured master keys")
)

// OpenPassword returns the plain text of a remote's sealed password (RemoteConfig.SealedPassword). Its errors are
// ErrPasswordNoKey, ErrPasswordUnknownKey and ErrPasswordUndecryptable, never the underlying error.
func (s *Store) OpenPassword(sealed string) (string, error) {
	password, err := s.box.Open(sealed)
	switch {
	case err == nil:
		return password, nil
	case errors.Is(err, secret.ErrNoKey):
		return "", ErrPasswordNoKey
	case errors.Is(err, secret.ErrUnknownKey):
		return "", ErrPasswordUnknownKey
	}
	return "", ErrPasswordUndecryptable
}

// Get returns a repository by name.
// The first repository a request gets is the one it addresses, for the request metrics.
//
// A name that is not a valid repository name, or that is not in the node's set of names, is ErrNotFound at once:
// no database round trip, and nothing kept, whatever the name (ErrNotFound does not quote a name that is not valid,
// which may be long).
func (s *Store) Get(ctx context.Context, name string) (*Repository, error) {
	if !ValidName(name) {
		return nil, ErrNotFound
	}
	if set := s.nameSet(ctx); set != nil {
		if _, ok := set[name]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
	}
	r, ok := s.cache.Get(name)
	if !ok {
		gen := s.gen.Load()
		s.loads.Add(1)
		err := db.Retry(ctx, s.pool, func() (err error) {
			r, err = s.load(ctx, s.pool, name)
			return err
		})
		if s.loaded != nil {
			s.loaded()
		}
		if err != nil {
			return nil, err
		}
		if s.gen.Load() == gen {
			s.cache.Set(name, r)
		}
	}
	metrics.SetRepository(ctx, r.Name, string(r.Kind))
	return r.Clone(), nil
}

// GetByID returns a repository by id.
func (s *Store) GetByID(ctx context.Context, id int64) (*Repository, error) {
	var name string
	err := db.Retry(ctx, s.pool, func() error {
		return s.pool.QueryRow(ctx, "SELECT name FROM repositories WHERE id = $1", id).Scan(&name)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: id %d", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, name)
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func (s *Store) load(ctx context.Context, q querier, name string) (*Repository, error) {
	var (
		r   Repository
		raw []byte
	)
	err := q.QueryRow(ctx, `SELECT id, name, format, kind, description, config, created_at, updated_at,
			replication_fenced_at
		FROM repositories WHERE name = $1`, name).
		Scan(&r.ID, &r.Name, &r.Format, &r.Kind, &r.Description, &raw, &r.CreatedAt, &r.UpdatedAt,
			&r.ReplicationFencedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	if err != nil {
		return nil, err
	}
	var sc storedConfig
	if err := json.Unmarshal(raw, &sc); err != nil {
		return nil, fmt.Errorf("decode config of %s: %w", name, err)
	}
	var members []string
	if r.Kind == Virtual {
		rows, err := q.Query(ctx, `SELECT m.name FROM virtual_members v JOIN repositories m ON m.id = v.member_id
			WHERE v.virtual_id = $1 ORDER BY v.position`, r.ID)
		if err != nil {
			return nil, err
		}
		if members, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, err
		}
	}
	r.fromStored(sc, members)
	return &r, nil
}

// List returns every repository ordered by name.
func (s *Store) List(ctx context.Context) ([]*Repository, error) {
	rows, err := s.pool.Query(ctx, `SELECT name FROM repositories ORDER BY name`)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make([]*Repository, 0, len(names))
	for _, n := range names {
		r, err := s.Get(metrics.WithoutRequest(ctx), n)
		if errors.Is(err, ErrNotFound) {
			continue // deleted meanwhile
		}
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Create stores a new repository.
func (s *Store) Create(ctx context.Context, r *Repository) (*Repository, error) {
	if err := sealExports(r, nil, s.box); err != nil {
		return nil, err
	}
	if err := r.validate(s.formatKnown); err != nil {
		return nil, err
	}
	if err := s.sealPassword(r, nil); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if s.nameCheck != nil {
			if err := s.nameCheck(ctx, tx, r); err != nil {
				return err
			}
		}
		cfg, _ := json.Marshal(r.toStored())
		err := tx.QueryRow(ctx, `INSERT INTO repositories (name, format, kind, description, config)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`, r.Name, r.Format, r.Kind, r.Description, cfg).Scan(&r.ID)
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: %s", ErrExists, r.Name)
		}
		if err != nil {
			return err
		}
		if err := s.writeMembers(ctx, tx, r); err != nil {
			return err
		}
		if err := s.hook(ctx, tx, r.ID, nil, r); err != nil {
			return err
		}
		return notify.Publish(ctx, tx, Topic, r.Name)
	})
	if err != nil {
		return nil, err
	}
	s.invalidate()
	return s.Get(ctx, r.Name)
}

// Update replaces a repository's configuration. Name, format and kind cannot change. A replica keeps what it copied
// from its home (see UpdateFromHome).
func (s *Store) Update(ctx context.Context, name string, r *Repository) (*Repository, error) {
	return s.update(ctx, name, r, false)
}

// UpdateFromHome is Update for replication: it changes what a replica copies from its home, which Update keeps.
func (s *Store) UpdateFromHome(ctx context.Context, name string, r *Repository) (*Repository, error) {
	return s.update(ctx, name, r, true)
}

func (s *Store) update(ctx context.Context, name string, r *Repository, fromHome bool) (*Repository, error) {
	r.Name = name
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock the row before reading it: the definition read is the one this update replaces (the change hook
		// compares them).
		if _, err := tx.Exec(ctx, "SELECT 1 FROM repositories WHERE name = $1 FOR UPDATE", name); err != nil {
			return err
		}
		cur, err := s.load(ctx, tx, name)
		if err != nil {
			return err
		}
		if r.Format == "" {
			r.Format = cur.Format
		}
		if r.Kind == "" {
			r.Kind = cur.Kind
		}
		if r.Format != cur.Format || r.Kind != cur.Kind {
			return invalid("format and kind cannot be changed; create a new repository instead")
		}
		if !fromHome {
			r.keepHome(cur)
		}
		if err := sealExports(r, cur, s.box); err != nil {
			return err
		}
		if err := r.validate(s.formatKnown); err != nil {
			return err
		}
		if err := s.sealPassword(r, cur.Remote); err != nil {
			return err
		}
		r.ID = cur.ID
		cfg, _ := json.Marshal(r.toStored())
		if _, err := tx.Exec(ctx, `UPDATE repositories SET description = $2, config = $3, updated_at = now()
			WHERE id = $1`, r.ID, r.Description, cfg); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM virtual_members WHERE virtual_id = $1", r.ID); err != nil {
			return err
		}
		// Exports queued for, or failed at, targets that were removed have nowhere to go.
		names := []string{}
		for _, t := range r.ExportTargets() {
			names = append(names, t.Name)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM export_outbox WHERE repository_id = $1 AND NOT (target = ANY($2))",
			r.ID, names); err != nil {
			return err
		}
		if err := s.writeMembers(ctx, tx, r); err != nil {
			return err
		}
		if err := s.hook(ctx, tx, r.ID, cur, r); err != nil {
			return err
		}
		return notify.Publish(ctx, tx, Topic, name)
	})
	if err != nil {
		return nil, err
	}
	s.invalidate()
	return s.Get(ctx, name)
}

// Delete removes a repository and its artifacts. Blobs are reclaimed later by garbage collection.
func (s *Store) Delete(ctx context.Context, name string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock the row first: setting a hold share-locks it, so no hold can appear between the check and the delete.
		var id int64
		err := tx.QueryRow(ctx, "SELECT id FROM repositories WHERE name = $1 FOR UPDATE", name).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		if err != nil {
			return err
		}
		var held bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM artifacts WHERE repository_id = $1 AND legal_hold)",
			id).Scan(&held); err != nil {
			return err
		}
		if held {
			return fmt.Errorf("%w: release the holds before deleting %s", ErrHeld, name)
		}
		// Virtual repository releases pin artifacts of their members and belong to their virtual repository; builds
		// pin the artifacts they produced.
		var inRelease bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM virtual_releases WHERE repository_id = $1)
			OR EXISTS (SELECT 1 FROM virtual_release_artifacts WHERE repository_id = $1)
			OR EXISTS (SELECT 1 FROM build_artifacts WHERE repository_id = $1)`, id).Scan(&inRelease); err != nil {
			return err
		}
		if inRelease {
			return fmt.Errorf("%w: delete the releases of %s, and the releases and builds naming its artifacts, first",
				ErrInRelease, name)
		}
		if err := s.hook(ctx, tx, id, nil, nil); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM repositories WHERE id = $1", id)
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: %s", ErrInUse, name)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		// Vulnerability exceptions name repositories; they must not carry over to a new repository of the same name.
		tag, err = tx.Exec(ctx, "DELETE FROM vuln_exceptions WHERE repository = $1", name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			if err := notify.Publish(ctx, tx, vulnTopic, name); err != nil {
				return err
			}
		}
		return notify.Publish(ctx, tx, Topic, name)
	})
	if err == nil {
		s.invalidate()
	}
	return err
}

func (s *Store) writeMembers(ctx context.Context, tx pgx.Tx, r *Repository) error {
	if r.Kind != Virtual {
		return nil
	}
	for i, m := range r.Virtual.Members {
		var (
			id     int64
			format string
			kind   Kind
		)
		err := tx.QueryRow(ctx, "SELECT id, format, kind FROM repositories WHERE name = $1", m).Scan(&id, &format, &kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return invalid("member %q does not exist", m)
		}
		if err != nil {
			return err
		}
		if format != r.Format {
			return invalid("member %q is a %s repository; members must have format %s", m, format, r.Format)
		}
		if m == r.Virtual.DefaultDeploy && kind != Local {
			return invalid("virtual.defaultDeploy %q must be a local repository", m)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO virtual_members (virtual_id, member_id, position) VALUES ($1, $2, $3)",
			r.ID, id, i); err != nil {
			return err
		}
	}
	return nil
}

// sealPassword encrypts a newly supplied password, or carries over the stored one when none was supplied.
func (s *Store) sealPassword(r *Repository, cur *RemoteConfig) error {
	if r.Remote == nil {
		return nil
	}
	switch {
	case r.Remote.Password == nil:
		if cur != nil {
			// Kept, and re-wrapped with the current master key, so an update never writes back a value on an old key.
			r.Remote.sealedPassword = s.box.Upgrade(cur.sealedPassword)
		}
	case *r.Remote.Password == "":
		r.Remote.sealedPassword = ""
	default:
		sealed, err := s.box.Seal(*r.Remote.Password)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		r.Remote.sealedPassword = sealed
	}
	r.Remote.Password = nil
	return nil
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func isForeignKeyViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23503"
}
