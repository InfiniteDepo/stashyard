// SPDX-License-Identifier: Apache-2.0

//go:build unix

package blobcache

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// lockDir takes an exclusive lock on the file at path (flock), held until the returned Closer is closed or the
// process ends: a crashed process leaves no lock behind. ErrLocked if another process holds it.
func lockDir(path string) (io.Closer, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the cache's own lock file
	if err != nil {
		return nil, fmt.Errorf("blobcache: lock file: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // G115: a file descriptor fits an int
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("blobcache: lock %s: %w", path, err)
	}
	return f, nil
}
