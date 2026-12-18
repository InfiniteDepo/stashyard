// SPDX-License-Identifier: Apache-2.0

//go:build windows

package blobcache

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// lockDir takes an exclusive lock on the file at path (LockFileEx), held until the returned Closer is closed or
// the process ends. ErrLocked if another process holds it.
func lockDir(path string) (io.Closer, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the cache's own lock file
	if err != nil {
		return nil, fmt.Errorf("blobcache: lock file: %w", err)
	}
	var ol windows.Overlapped
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &ol)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("blobcache: lock %s: %w", path, err)
	}
	return f, nil
}
