// SPDX-License-Identifier: Apache-2.0

package db

import "time"

// LoadMigrationsForTest exposes loadMigrations to the external test package.
var LoadMigrationsForTest = loadMigrations

// NoTxBlockers is the query the log of a noTransaction migration suggests.
const NoTxBlockers = noTxBlockers

// MigrateForTest and MigrateDownForTest apply and revert the given migrations instead of the embedded ones.
var (
	MigrateForTest     = migrate
	MigrateDownForTest = migrateDown
)

// Retryable and CommitRetryable expose the failover classification to the external test package.
var (
	Retryable       = retryable
	CommitRetryable = commitRetryable
)

// FastRetries shortens the waits between retries for the test.
func FastRetries(t interface{ Cleanup(func()) }) {
	old := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { retryDelays = old })
}
