// SPDX-License-Identifier: Apache-2.0

// Package buildinfo holds version information stamped in at build time.
package buildinfo

import (
	"fmt"
	"runtime"
)

// These are set with -ldflags "-X github.com/infinitedepo/stashyard/internal/buildinfo.Version=..." by the Makefile
// and the release tooling. Development builds keep the defaults.
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// String returns a one-line description of the build.
func String() string {
	return fmt.Sprintf("stashyard %s (commit %s, built %s, %s %s/%s)",
		Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
