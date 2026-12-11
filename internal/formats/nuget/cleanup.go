// SPDX-License-Identifier: Apache-2.0

package nuget

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/cleanup"
)

// planCleanup treats a version's .nupkg and .nuspec as one unit: the version goes with its .nupkg, never before it.
var planCleanup = cleanup.UnitPlanner(func(p string) (string, bool, bool) {
	segs := strings.Split(p, "/")
	if len(segs) != 3 || segs[1] == dirMeta {
		return "", false, false
	}
	key := segs[0] + "/" + segs[1]
	switch segs[2] {
	case segs[0] + "." + segs[1] + ".nupkg":
		return key, true, true
	case segs[0] + ".nuspec":
		return key, false, true
	}
	return "", false, false
})

func init() { cleanup.RegisterPlanner(Name, planCleanup) }
