// SPDX-License-Identifier: Apache-2.0

package notify_test

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/notify"
)

func TestPublishDeliveredAfterCommitOnly(t *testing.T) {
	pool := dbtest.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bus := notify.NewBus(pool, slog.New(slog.DiscardHandler))
	got := make(chan string, 10)
	bus.Subscribe("repo", func(key string) { got <- key })
	var resets atomic.Int32
	bus.OnReset(func() { resets.Add(1) })
	go bus.Run(ctx)
	<-bus.Ready()
	if resets.Load() != 1 {
		t.Errorf("resets after connect = %d, want 1", resets.Load())
	}

	// A rolled-back change is never announced.
	_ = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := notify.Publish(ctx, tx, "repo", "rolled-back"); err != nil {
			t.Fatal(err)
		}
		return errors.New("rollback")
	})
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return notify.Publish(ctx, tx, "repo", "example-repo") }); err != nil {
		t.Fatal(err)
	}
	if err := notify.Publish(ctx, pool, "other-topic", "ignored"); err != nil {
		t.Fatal(err)
	}
	select {
	case k := <-got:
		if k != "example-repo" {
			t.Errorf("got %q, want example-repo (rolled-back notifications must not arrive)", k)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("notification not delivered")
	}
}

func TestReconnectResets(t *testing.T) {
	pool := dbtest.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bus := notify.NewBus(pool, slog.New(slog.DiscardHandler))
	var resets atomic.Int32
	bus.OnReset(func() { resets.Add(1) })
	go bus.Run(ctx)
	<-bus.Ready()

	// Kill the listener's backend connection.
	if _, err := pool.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE query LIKE 'LISTEN%' AND pid <> pg_backend_pid()`); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for resets.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("listener did not reconnect and reset caches")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestListenerLeavesReadOnlyServer: a failover that demotes the listener's server but keeps it running closes no
// connection. The listener finds out at its next check, drops the pool's connections to that server and listens
// again on a writable one, resetting the caches.
func TestListenerLeavesReadOnlyServer(t *testing.T) {
	notify.CheckInterval = 200 * time.Millisecond
	defer func() { notify.CheckInterval = 5 * time.Second }()
	pool := dbtest.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The only idle connection, which the listener will take, talks to a "demoted" server.
	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	c.Release()

	bus := notify.NewBus(pool, slog.New(slog.DiscardHandler))
	got := make(chan string, 10)
	bus.Subscribe("repo", func(key string) { got <- key })
	var resets atomic.Int32
	bus.OnReset(func() { resets.Add(1) })
	go bus.Run(ctx)
	<-bus.Ready()

	deadline := time.Now().Add(10 * time.Second)
	for resets.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the listener stayed on the read-only server")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := notify.Publish(ctx, pool, "repo", "after-failover"); err != nil {
		t.Fatal(err)
	}
	select {
	case k := <-got:
		if k != "after-failover" {
			t.Errorf("got %q", k)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("notification not delivered after the listener moved")
	}
}
