// SPDX-License-Identifier: Apache-2.0

package db

import (
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// dialControl returns a dialer's Control that bounds how long data sent on a database connection may stay
// unacknowledged (TCP_USER_TIMEOUT) before the kernel drops the connection. A server that vanished without closing
// it (a crashed host, a killed container) answers nothing, and without the bound a statement sent to it waits for
// the kernel's retransmissions, about 15 minutes. With keepalives on, it also bounds how long unanswered probes
// keep an idle connection.
func dialControl(timeout time.Duration) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		if !strings.HasPrefix(network, "tcp") {
			return nil
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(timeout.Milliseconds()))
		})
		if err != nil {
			return err
		}
		return serr
	}
}
