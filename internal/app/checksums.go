// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/jobs"
)

// The blob.checksums job fills the SHA-1 and MD5 of blobs stored before migration 0021 (ADR 0020). New uploads get
// them at ingest, so once a run finds nothing left the scheduled runs are a cheap index scan.
const (
	checksumsJobKind = "blob.checksums"
	// checksumsInterval is how often a run is scheduled; an unfinished run queues the next one sooner.
	checksumsInterval = 6 * time.Hour
	// checksumsBudget bounds one run, so the job's lease and a node's shutdown are never held up for long.
	checksumsBudget = 10 * time.Minute
	// checksumsRate caps the object store reads of the backfill, leaving the store to clients.
	checksumsRate = 32 << 20
	// checksumsPause separates an unfinished run from the next.
	checksumsPause = time.Minute
)

// checksumsLockKey keeps one backfill running in the cluster at a time: runs are idempotent, but two would read the
// same blobs.
var checksumsLockKey = db.LockKey("blob-checksums")

func (a *App) runChecksums(ctx context.Context, _ jobs.Job) error {
	var st blob.BackfillStats
	acquired, err := db.TryLock(ctx, a.Pool, checksumsLockKey, func(ctx context.Context, _ *pgxpool.Conn) error {
		var err error
		st, err = a.Blobs.BackfillChecksums(ctx, blob.BackfillOptions{Budget: checksumsBudget,
			BytesPerSecond: checksumsRate}, a.Log)
		return err
	})
	if err != nil || !acquired {
		return err
	}
	if st.Filled+st.Missing+st.Errors > 0 {
		a.Log.Info("blob checksums filled", "filled", st.Filled, "missing", st.Missing, "errors", st.Errors,
			"bytes", st.Bytes, "done", st.Done)
	}
	if !st.Done && st.Filled > 0 {
		// More to do: continue soon rather than at the next scheduled run. A run that filled nothing (only
		// unreadable blobs left) waits for the schedule instead of spinning. No unique key: this job may itself be
		// a continuation, still running. A second chain (from the schedule) ends at the lock, which it cannot take.
		if _, _, err := jobs.Enqueue(ctx, a.Pool, checksumsJobKind, struct{}{}, jobs.EnqueueOptions{
			RunAt: time.Now().Add(checksumsPause)}); err != nil {
			return err
		}
	}
	if st.Errors > 0 {
		// Reported, not retried by the queue: the next run retries the blobs that failed.
		a.Log.Warn("blob checksums: some blobs could not be read", "errors", st.Errors, "last", st.LastErrorMsg)
	}
	return nil
}
