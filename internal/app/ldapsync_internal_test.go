// SPDX-License-Identifier: Apache-2.0

package app

import "testing"

func TestTooManyGone(t *testing.T) {
	for _, c := range []struct {
		checked, gone int
		want          bool
	}{
		{1, 1, false}, {3, 3, false}, // too few users to judge
		{4, 2, false}, {4, 3, true}, {10, 5, false}, {10, 6, true}, {10, 0, false},
	} {
		if got := tooManyGone(c.checked, c.gone); got != c.want {
			t.Errorf("tooManyGone(%d, %d) = %v", c.checked, c.gone, got)
		}
	}
}
