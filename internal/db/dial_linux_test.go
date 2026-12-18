// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"golang.org/x/sys/unix"
)

// TestTCPUserTimeout: database connections bound unacknowledged data by the configured TCP_USER_TIMEOUT, or by
// the default.
func TestTCPUserTimeout(t *testing.T) {
	ctx := context.Background()
	for set, want := range map[time.Duration]time.Duration{0: db.DefaultTCPUserTimeout, 7 * time.Second: 7 * time.Second} {
		pool, err := db.Open(ctx, db.Config{URL: dbtest.URL(t), TCPUserTimeout: set})
		if err != nil {
			t.Fatal(err)
		}
		c, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tcp, ok := c.Conn().PgConn().Conn().(*net.TCPConn)
		if !ok {
			c.Release()
			db.Close(pool)
			t.Skip("the test database is not reached over TCP")
		}
		raw, err := tcp.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var got int
		var gerr error
		_ = raw.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT) })
		c.Release()
		db.Close(pool)
		if gerr != nil || time.Duration(got)*time.Millisecond != want {
			t.Errorf("TCPUserTimeout %v: the socket has %dms (%v), want %v", set, got, gerr, want)
		}
	}
}
