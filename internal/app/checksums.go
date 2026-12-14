// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"time"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// The blob.checksums job fills the SHA-1 and MD5 of blobs stored before migration 0021 (ADR 0020), configured by
// blob.checksums. New uploads get them at ingest. Each run continues from the cursor the previous one saved. Once a
// run went round every blob, the scheduled runs do nothing for a week (blob.DefaultChecksumRetry); then one walks the
// primary key of every blob again (about half a second per million blobs, filtering on the NULL columns: there is no
// index on them) for blobs that nodes of the earlier release stored meanwhile and failed blobs due for a retry.
const (
	checksumsJobKind = "blob.checksums"
	// checksumsPause separates an unfinished run from the next.
	checksumsPause = time.Minute
)

func (a *App) runChecksums(ctx context.Context, _ jobs.Job) error {
	cfg := a.Config.Blob.Checksums
	if !cfg.Enabled {
		return nil // a continuation queued before the job was turned off
	}
	// One run at a time in the cluster: a run that finds another holding the backfill's lock returns Busy.
	st, err := a.Blobs.BackfillChecksums(ctx, blob.BackfillOptions{Budget: cfg.Budget,
		BytesPerSecond: int64(cfg.BytesPerSecond)}, a.Log)
	// Counted also when the run ended in an error: what it filled stays filled.
	metrics.BlobChecksumsFilled.Add(float64(st.Filled))
	metrics.BlobChecksumsFailed.WithLabelValues("missing").Add(float64(st.Missing))
	metrics.BlobChecksumsFailed.WithLabelValues("unreadable").Add(float64(st.Unreadable))
	if err != nil || st.Busy {
		return err
	}
	if st.Filled+st.Missing+st.Unreadable > 0 {
		a.Log.Info("blob checksums filled", "filled", st.Filled, "missing", st.Missing, "unreadable", st.Unreadable,
			"bytes", st.Bytes, "done", st.Done, "pending", st.Pending)
	}
	if !st.Done {
		// More to do: continue soon rather than at the next scheduled run. The cursor and the skip of failed blobs
		// make every run progress, so a run that filled nothing does not repeat the same reads. No unique key: this
		// job may itself be a continuation, still running. A second chain (from the schedule) ends at the lock,
		// which it cannot take.
		if _, _, err := jobs.Enqueue(ctx, a.Pool, checksumsJobKind, struct{}{}, jobs.EnqueueOptions{
			RunAt: time.Now().Add(checksumsPause)}); err != nil {
			return err
		}
	}
	if st.Unreadable > 0 {
		// Reported, not retried by the queue: the blobs are retried once blob.checksums' retry interval passed.
		a.Log.Warn("blob checksums: some blobs could not be read", "unreadable", st.Unreadable, "last", st.LastErrorMsg)
	}
	return nil
}
