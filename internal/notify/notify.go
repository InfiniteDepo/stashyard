// SPDX-License-Identifier: Apache-2.0

// Package notify broadcasts cache invalidations to every node over PostgreSQL LISTEN/NOTIFY (ADR 0004).
//
// Correctness never depends on delivery: caches also expire on their own, and whenever the listener (re)connects
// every reset hook runs, so a node that missed notifications starts again with empty caches.
package notify

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
)

// Channel is the PostgreSQL notification channel.
const Channel = "stashyard_invalidate"

// Execer is a pool or transaction.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Publish announces that key under topic changed. Inside a transaction the notification is delivered only if the
// transaction commits, so other nodes never invalidate for a change that did not happen.
func Publish(ctx context.Context, q Execer, topic, key string) error {
	_, err := q.Exec(ctx, "SELECT pg_notify($1, $2)", Channel, topic+" "+key)
	return err
}

// Bus delivers notifications to subscribers on this node.
type Bus struct {
	pool   *pgxpool.Pool
	log    *slog.Logger
	mu     sync.RWMutex
	subs   map[string][]func(key string)
	resets []func()
	ready  chan struct{}
	once   sync.Once
}

// NewBus returns a Bus. Subscribe before calling Run.
func NewBus(pool *pgxpool.Pool, log *slog.Logger) *Bus {
	return &Bus{pool: pool, log: log, subs: map[string][]func(string){}, ready: make(chan struct{})}
}

// Subscribe calls fn with the key of every notification on topic.
func (b *Bus) Subscribe(topic string, fn func(key string)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subs[topic] = append(b.subs[topic], fn)
}

// OnReset registers fn to run whenever notifications may have been missed (at every (re)connect).
func (b *Bus) OnReset(fn func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.resets = append(b.resets, fn)
}

// Ready is closed once the first LISTEN succeeded.
func (b *Bus) Ready() <-chan struct{} { return b.ready }

// CheckInterval is how often the listener checks that its server is still the writable primary. A failover that
// demotes the server but leaves it running (fenced, or turned into a standby) closes no connection, and
// notifications sent on the new primary never reach a listener on the old one.
var CheckInterval = 5 * time.Second

// Run listens until ctx ends, reconnecting with backoff after errors.
func (b *Bus) Run(ctx context.Context) {
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		listened, err := b.listen(ctx)
		if ctx.Err() != nil {
			return
		}
		if listened {
			backoff = 100 * time.Millisecond // it was connected: reconnect at once, as after a failover
		}
		b.log.Warn("notification listener disconnected; caches reset on reconnect", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 10*time.Second)
	}
}

// listen listens on one connection until an error, and reports whether it got as far as listening.
func (b *Bus) listen(ctx context.Context) (bool, error) {
	conn, err := b.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	// LISTEN state is per connection: never return it to the pool.
	defer func() {
		_ = conn.Conn().Close(context.Background())
		conn.Release()
	}()
	if _, err := conn.Exec(ctx, "LISTEN "+Channel); err != nil {
		return false, err
	}
	b.reset()
	b.once.Do(func() { close(b.ready) })
	check := time.Now().Add(CheckInterval)
	for {
		if !time.Now().Before(check) {
			// Check now and then that the server is still the primary.
			if err := db.CheckWritable(ctx, conn); err != nil {
				if db.ReadOnly(err) {
					db.DropReadOnly(b.pool)
				}
				return true, err
			}
			check = time.Now().Add(CheckInterval)
		}
		wctx, cancel := context.WithDeadline(ctx, check)
		n, err := conn.Conn().WaitForNotification(wctx)
		cancel()
		if err != nil && ctx.Err() == nil && wctx.Err() != nil {
			continue // time for the check; a timeout leaves the connection usable
		}
		if err != nil {
			return true, err
		}
		topic, key, _ := strings.Cut(n.Payload, " ")
		b.mu.RLock()
		subs := b.subs[topic]
		b.mu.RUnlock()
		for _, fn := range subs {
			fn(key)
		}
	}
}

func (b *Bus) reset() {
	b.mu.RLock()
	resets := b.resets
	b.mu.RUnlock()
	for _, fn := range resets {
		fn()
	}
}
