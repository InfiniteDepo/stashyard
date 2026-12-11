// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/cleanup"
)

// planCleanup treats a version's .info, .mod and .zip as one unit: the version goes with its .zip, never before it.
var planCleanup = cleanup.UnitPlanner(func(p string) (string, bool, bool) {
	if !strings.Contains(p, "/@v/") {
		return "", false, false
	}
	for _, ext := range []string{".zip", ".info", ".mod"} {
		if key, found := strings.CutSuffix(p, ext); found {
			return key, ext == ".zip", true
		}
	}
	return "", false, false
})

func init() { cleanup.RegisterPlanner(Name, planCleanup) }
