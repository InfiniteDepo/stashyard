// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package db

import "syscall"

// dialControl sets nothing outside Linux: keepalives alone notice a vanished server there.
func dialControl(string, string, syscall.RawConn) error { return nil }
