// SPDX-License-Identifier: Apache-2.0

package remote

import "testing"

func FuzzParseChallenge(f *testing.F) {
	f.Add(`Bearer realm="https://auth.example.org/token",service="registry.example.org",scope="repository:a:pull"`)
	f.Add(`Basic realm="x"`)
	f.Fuzz(func(t *testing.T, h string) { _, _ = ParseChallenge(h) })
}
