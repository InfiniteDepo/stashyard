// SPDX-License-Identifier: Apache-2.0

package bazel

import (
	"cmp"
	"math/big"
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Module versions are ordered as Bazel orders them. OSV has no Bazel ecosystem; cleanup ranks module versions,
// and metadata.json lists them, with this order.
func init() {
	vuln.RegisterVersionOrder(Name, vuln.VersionOrder{Compare: compareVersions, Prerelease: isPrerelease})
}

// compareVersions orders two versions as Bazel does (its "relaxed semver"): the release identifiers one by one
// (numbers by value, below any other identifier, which compare as text), a shorter release first; then a version
// with a pre-release before the same version without; build metadata is ignored.
func compareVersions(a, b string) (int, bool) {
	if !validVersion(a) || !validVersion(b) {
		return 0, false
	}
	ar, ap := splitVersion(a)
	br, bp := splitVersion(b)
	if c := compareIdents(ar, br); c != 0 {
		return c, true
	}
	switch {
	case ap == "" && bp == "":
		return 0, true
	case ap == "":
		return 1, true
	case bp == "":
		return -1, true
	}
	return compareIdents(ap, bp), true
}

func isPrerelease(v string) bool {
	_, pre := splitVersion(v)
	return pre != ""
}

// splitVersion returns a version's release and pre-release, without build metadata.
func splitVersion(v string) (string, string) {
	v, _, _ = strings.Cut(v, "+")
	rel, pre, _ := strings.Cut(v, "-")
	return rel, pre
}

func compareIdents(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if c := compareIdent(as[i], bs[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(as), len(bs))
}

func compareIdent(a, b string) int {
	an, bn := numeric(a), numeric(b)
	switch {
	case an && bn:
		x, _ := new(big.Int).SetString(a, 10)
		y, _ := new(big.Int).SetString(b, 10)
		return x.Cmp(y)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

func numeric(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
