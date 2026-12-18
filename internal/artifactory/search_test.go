// SPDX-License-Identifier: Apache-2.0

package artifactory

import "testing"

// TestScanWindow: a sorted query reads its whole window in one statement, so its sort runs once; an unsorted one
// pages through the index. Rows the caller may not see add scanSlack to the window, and only then; sortedSlack
// to a sorted one, whose window is held in memory.
func TestScanWindow(t *testing.T) {
	for _, c := range []struct {
		sorted, allVisible   bool
		offset, limit        int
		wantPage, wantBudget int
	}{
		{true, true, 90000, 10000, 100001, 100001},
		{true, false, 90000, 10000, 100001 + sortedSlack, 100001 + sortedSlack},
		{true, true, 0, 10, 11, 11},
		{false, true, 90000, 10000, 10001, 100001},
		{false, true, 0, 10000, 10001, 10001},
		{false, true, 0, 100, 101, 101},
		{false, false, 0, 10000, 10001, 10001 + scanSlack},
		{false, false, 0, 10, itemPage, 11 + scanSlack},
		{false, true, 0, 10, 11, 11},
	} {
		page, budget := scanWindow(c.sorted, c.allVisible, c.offset, c.limit)
		if page != c.wantPage || budget != c.wantBudget {
			t.Errorf("scanWindow(%v, %v, %d, %d) = %d, %d; want %d, %d", c.sorted, c.allVisible, c.offset, c.limit,
				page, budget, c.wantPage, c.wantBudget)
		}
		if c.sorted && page != budget {
			t.Errorf("scanWindow(%v, %v, %d, %d): a sorted window takes more than one statement", c.sorted,
				c.allVisible, c.offset, c.limit)
		}
	}
}
