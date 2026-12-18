// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package blobcache

import (
	"io"
	"os"
)

// lockDir has no lock to take on this platform: the directory must not be shared (docs/configuration.md).
func lockDir(path string) (io.Closer, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the cache's own lock file
}
