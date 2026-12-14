// SPDX-License-Identifier: Apache-2.0

package blob

// SetPendingWindow makes the pending estimate count n blobs after the cursor, until the returned function restores it.
func SetPendingWindow(n int64) (restore func()) {
	old := pendingWindow
	pendingWindow = n
	return func() { pendingWindow = old }
}
