// SPDX-License-Identifier: Apache-2.0

// Package rewrap finds every secret stored sealed with the secrets key (secret.Box) and moves those sealed with a
// previous master key to the current one, for master key rotation (docs/how-to/rotate-master-key.md). The stored
// secrets are upstream passwords and export target credentials in repository definitions, webhook secrets,
// identity provider tokens, replication peer keys, and files formats store sealed (format.Sealer), such as apk
// signing keys.
//
// Re-wrapping is idempotent and resumable: a value already on the current key is left alone, and each batch commits
// on its own, so a run that stops can simply be started again. It is safe while nodes serve traffic: a value is
// replaced only if it is still the one read (an update meanwhile wins, and writers seal with the current key), and
// one run at a time holds a cluster-wide advisory lock, under which every batch's transaction is fenced.
package rewrap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/secret"
)

// UnknownKey labels values that name no key ID (sealed before IDs were recorded) and that no configured key opens.
const UnknownKey = "unknown"

// lockKey serializes rewrap runs across the cluster.
var lockKey = db.LockKey("secrets-rewrap")

// DefaultBatchSize is how many rows a batch reads and re-wraps in one transaction.
const DefaultBatchSize = 100

// Store finds and re-wraps stored secrets.
type Store struct {
	pool      *pgxpool.Pool
	box       *secret.Box
	blobs     *blob.Store
	artifacts *artifact.Store
	log       *slog.Logger
	// files caches sealed files by blob digest: blobs are immutable, so Status reads each one once.
	files sync.Map
}

// New returns a Store. Formats must be registered (sealed files are found through them).
func New(pool *pgxpool.Pool, box *secret.Box, blobs *blob.Store, artifacts *artifact.Store, log *slog.Logger) *Store {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Store{pool: pool, box: box, blobs: blobs, artifacts: artifacts, log: log}
}

// Options control a Rewrap run.
type Options struct {
	// DryRun reports what would be re-wrapped and changes nothing.
	DryRun bool
	// BatchSize is how many rows each batch reads; DefaultBatchSize if 0.
	BatchSize int
	// AfterBatch, if set, is called after each batch commits.
	AfterBatch func(location string, rewrapped int)
}

// LocationReport counts the values of one location.
type LocationReport struct {
	Name string `json:"name"`
	// Values is how many sealed values were found.
	Values int `json:"values"`
	// Current were already on the current key.
	Current int `json:"current"`
	// Rewrapped were moved to the current key (with DryRun: would be).
	Rewrapped int `json:"rewrapped"`
	// Changed were replaced by their writer between the read and the write; the writer sealed them with the
	// current key.
	Changed int `json:"changed"`
	// Failed could not be re-wrapped (Report.Failures says why).
	Failed int `json:"failed"`
}

// Failure is a value that could not be re-wrapped.
type Failure struct {
	Ref string `json:"ref"`
	Err string `json:"error"`
}

// Report is the outcome of a Rewrap run.
type Report struct {
	DryRun     bool             `json:"dryRun"`
	CurrentKey string           `json:"currentKey"`
	Locations  []LocationReport `json:"locations"`
	Failures   []Failure        `json:"failures,omitempty"`
}

// Rewrapped is the total moved to the current key.
func (r Report) Rewrapped() int {
	n := 0
	for _, l := range r.Locations {
		n += l.Rewrapped
	}
	return n
}

// ErrFailed is returned by Rewrap when some values could not be re-wrapped.
var ErrFailed = errors.New("some secrets could not be re-wrapped")

// Rewrap moves every stored secret to the current master key, in batches, each in its own transaction. Another run
// on any node holds the cluster-wide lock until it finishes; this one waits for it, then finds little left to do.
// Values that cannot be re-wrapped (sealed with a key that is not configured, or unreadable) are reported, and
// the run goes on with the others; it then returns ErrFailed.
func (s *Store) Rewrap(ctx context.Context, opts Options) (Report, error) {
	rep := Report{DryRun: opts.DryRun, CurrentKey: s.box.CurrentKeyID()}
	if !s.box.Enabled() {
		return rep, secret.ErrNoKey
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = DefaultBatchSize
	}
	err := db.WithLock(ctx, s.pool, lockKey, func(ctx context.Context, _ *pgxpool.Conn) error {
		for _, loc := range s.locations() {
			lr := LocationReport{Name: loc.name}
			err := s.rewrapLocation(ctx, loc, opts, &lr, &rep.Failures)
			rep.Locations = append(rep.Locations, lr)
			if err != nil {
				return fmt.Errorf("%s: %w", loc.name, err)
			}
		}
		return nil
	})
	if err == nil && len(rep.Failures) > 0 {
		err = fmt.Errorf("%w: %d", ErrFailed, len(rep.Failures))
	}
	return rep, err
}

func (s *Store) rewrapLocation(ctx context.Context, loc location, opts Options, lr *LocationReport, failures *[]Failure) error {
	var after int64
	for {
		vals, last, more, err := loc.page(ctx, after, opts.BatchSize)
		if err != nil || !more {
			return err
		}
		after = last
		var changes []change
		for _, v := range vals {
			lr.Values++
			if v.err != nil {
				lr.Failed++
				*failures = append(*failures, Failure{Ref: v.ref, Err: v.err.Error()})
				continue
			}
			next, changed, err := s.box.Rewrap(v.sealed)
			switch {
			case err != nil:
				lr.Failed++
				*failures = append(*failures, Failure{Ref: v.ref, Err: err.Error()})
			case !changed:
				lr.Current++
			default:
				changes = append(changes, change{v: v, next: next})
			}
		}
		if len(changes) == 0 {
			continue
		}
		if opts.DryRun {
			lr.Rewrapped += len(changes)
			continue
		}
		n, err := loc.write(ctx, changes)
		lr.Rewrapped += n
		if err != nil {
			return err
		}
		lr.Changed += len(changes) - n
		if opts.AfterBatch != nil {
			opts.AfterBatch(loc.name, n)
		}
	}
}

// Status counts stored secrets by the master key that sealed them.
type Status struct {
	// CurrentKey is the current key's ID.
	CurrentKey string `json:"currentKey"`
	// ByKey counts values by key ID (UnknownKey: values that predate key IDs, which no configured key opens).
	ByKey map[string]int `json:"byKey"`
	// Unreadable counts values that could not be read or parsed.
	Unreadable int `json:"unreadable"`
}

// Status reads every stored secret and counts them by key. It takes no lock and changes nothing.
func (s *Store) Status(ctx context.Context) (Status, error) {
	st := Status{CurrentKey: s.box.CurrentKeyID(), ByKey: map[string]int{}}
	seen := map[string]bool{} // sealed files' blobs: the cache keeps only these
	for _, loc := range s.locations() {
		var after int64
		for {
			vals, last, more, err := loc.page(ctx, after, DefaultBatchSize)
			if err != nil {
				return st, fmt.Errorf("%s: %w", loc.name, err)
			}
			if !more {
				break
			}
			after = last
			for _, v := range vals {
				if v.digest != "" {
					seen[v.digest] = true
				}
				if v.err != nil {
					st.Unreadable++
					continue
				}
				id, err := s.box.KeyOf(v.sealed)
				switch {
				case errors.Is(err, secret.ErrUnknownKey):
					st.ByKey[UnknownKey]++
				case err != nil:
					st.Unreadable++
				default:
					st.ByKey[id]++
				}
			}
		}
	}
	s.files.Range(func(k, _ any) bool {
		if !seen[k.(string)] {
			s.files.Delete(k)
		}
		return true
	})
	return st, nil
}

// OnOldKeys counts the values not on the current key, by key ID.
func (st Status) OnOldKeys() map[string]int {
	out := map[string]int{}
	for id, n := range st.ByKey {
		if id != st.CurrentKey && n > 0 {
			out[id] = n
		}
	}
	return out
}

// Removable reports whether nothing needs a previous key: no value is on another key, and none is unreadable (an
// unreadable value may need one).
func (st Status) Removable() bool { return len(st.OnOldKeys()) == 0 && st.Unreadable == 0 }

// Missing returns the IDs of the keys values need that box does not have, sorted (UnknownKey included).
func (st Status) Missing(box *secret.Box) []string {
	var out []string
	for id, n := range st.ByKey {
		if n > 0 && (id == UnknownKey || !box.HasKey(id)) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// MissingKeysError is returned by Check when stored secrets need keys this node does not have.
type MissingKeysError struct {
	// Counts holds the number of values per missing key ID (UnknownKey for values that predate key IDs).
	Counts map[string]int
}

func (e *MissingKeysError) Error() string {
	var parts []string
	for _, id := range slices.Sorted(maps.Keys(e.Counts)) {
		if id == UnknownKey {
			parts = append(parts, fmt.Sprintf("%d sealed before key IDs were recorded, with a key no configured key matches", e.Counts[id]))
		} else {
			parts = append(parts, fmt.Sprintf("%d sealed with master key %s", e.Counts[id], id))
		}
	}
	return "stored secrets need master keys this node does not have: " + strings.Join(parts, "; ") +
		". Add those keys to secrets.previousKeys (STASHYARD_SECRETS_PREVIOUS_KEYS) and restart; " +
		"`stashyard admin key-id` prints a key's ID. If a key is lost, set secrets.allowMissingKeys to start " +
		"anyway, then set the affected secrets again (docs/how-to/rotate-master-key.md)"
}

// Check fails with a MissingKeysError if stored secrets are sealed with keys this node does not have, so a node
// that would fail to decrypt them does not start; with allowMissing it logs the error instead. Errors reading the
// values are logged, not returned: they do not show a key is missing.
func (s *Store) Check(ctx context.Context, allowMissing bool) error {
	st, err := s.Status(ctx)
	if err != nil {
		s.log.Error("secrets: could not check which master keys stored secrets need; starting anyway", "err", err)
		return nil
	}
	if st.Unreadable > 0 {
		s.log.Error("secrets: some stored secrets could not be read, so the keys they need are not known; "+
			"`stashyard admin rewrap -dry-run` lists them", "unreadable", st.Unreadable)
	}
	if missing := st.Missing(s.box); len(missing) > 0 {
		e := &MissingKeysError{Counts: map[string]int{}}
		for _, id := range missing {
			e.Counts[id] = st.ByKey[id]
		}
		if !allowMissing {
			return e
		}
		s.log.Error("secrets: starting anyway (secrets.allowMissingKeys); these secrets fail when used", "err", e.Error())
	}
	if old := st.OnOldKeys(); len(old) > 0 {
		s.log.Warn("secrets: some stored secrets are sealed with previous master keys; run `stashyard admin rewrap`",
			"currentKey", st.CurrentKey, "onPreviousKeys", old)
	}
	return nil
}
