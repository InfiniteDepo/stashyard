// SPDX-License-Identifier: Apache-2.0

package nuget

import "testing"

func FuzzParseNuspec(f *testing.F) {
	f.Add([]byte(`<package><metadata><id>Mine.Lib</id><version>1.0.0</version><dependencies><group targetFramework="net8.0"><dependency id="x" version="[1,2)"/></group></dependencies></metadata></package>`))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseNuspec(b) })
}
