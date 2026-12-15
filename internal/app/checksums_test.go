// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"crypto/md5"  //nolint:gosec // G501: the checksums under test
	"crypto/sha1" //nolint:gosec // G505: the checksums under test
	"encoding/hex"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// TestArtifactChecksums covers the SHA-1 and MD5 of migration 0021 (ADR 0020): an upload records them, the artifact
// details show them, and the blob.checksums job fills them for content stored without them, on any node.
func TestArtifactChecksums(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"sums","format":"generic","kind":"local","anonymousRead":true}`)
	const content = "checksummed content"
	mustDo(t, 201, "PUT", a+"/generic/sums/app/1.0/app.bin", content, admin)
	s1, s5 := sha1.Sum([]byte(content)), md5.Sum([]byte(content)) //nolint:gosec // G401: the checksums under test
	wantSHA1, wantMD5 := hex.EncodeToString(s1[:]), hex.EncodeToString(s5[:])

	type detail struct {
		Digest string
		SHA1   string `json:"sha1"`
		MD5    string `json:"md5"`
	}
	get := func() detail {
		var d detail
		mustDo(t, 200, "GET", b+"/api/v1/repositories/sums/artifact?path=app/1.0/app.bin", "", nil).json(t, &d)
		return d
	}
	if d := get(); d.SHA1 != wantSHA1 || d.MD5 != wantMD5 {
		t.Fatalf("after upload: %+v, want sha1 %s md5 %s", d, wantSHA1, wantMD5)
	}

	// Content stored before the migration has none, and the details leave them out.
	ctx := context.Background()
	d := get()
	if _, err := nodes[0].app.Pool.Exec(ctx, "UPDATE blobs SET sha1 = NULL, md5 = NULL WHERE digest = $1", d.Digest); err != nil {
		t.Fatal(err)
	}
	// As right after the upgrade: no pass has finished (a scheduled run at startup may have, before the reset).
	if _, err := nodes[0].app.Pool.Exec(ctx, "UPDATE blob_checksum_state SET done_at = NULL"); err != nil {
		t.Fatal(err)
	}
	if d := get(); d.SHA1 != "" || d.MD5 != "" {
		t.Fatalf("without checksums: %+v, want none", d)
	}

	// The job fills them, and counts them.
	filled := testutil.ToFloat64(metrics.BlobChecksumsFilled)
	if _, _, err := jobs.Enqueue(ctx, nodes[1].app.Pool, "blob.checksums", struct{}{}, jobs.EnqueueOptions{}); err != nil {
		t.Fatal(err)
	}
	nodes[1].app.Queue.Kick()
	// The job counts what it filled once its transaction committed, so the count may come a moment after the
	// checksums show: both are waited for.
	deadline := time.Now().Add(30 * time.Second)
	for {
		d := get()
		got := testutil.ToFloat64(metrics.BlobChecksumsFilled)
		if d.SHA1 == wantSHA1 && d.MD5 == wantMD5 && got >= filled+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the job did not fill the checksums, or did not count them: %+v; "+
				"stashyard_blob_checksums_filled_total = %v, want at least %v", d, got, filled+1)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// With blob.checksums.enabled off, a queued run (a continuation from before) fills nothing.
func TestArtifactChecksumsDisabled(t *testing.T) {
	nodes := clusterWith(t, 1, func(c *config.Config) { c.Blob.Checksums.Enabled = false })
	a := nodes[0].url
	createRepo(t, a, `{"name":"sums","format":"generic","kind":"local","anonymousRead":true}`)
	mustDo(t, 201, "PUT", a+"/generic/sums/f.bin", "not to be checksummed", admin)
	ctx := context.Background()
	pool := nodes[0].app.Pool
	if _, err := pool.Exec(ctx, "UPDATE blobs SET sha1 = NULL, md5 = NULL"); err != nil {
		t.Fatal(err)
	}
	id, _, err := jobs.Enqueue(ctx, pool, "blob.checksums", struct{}{}, jobs.EnqueueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	nodes[0].app.Queue.Kick()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var state string
		if err := pool.QueryRow(ctx, "SELECT state FROM jobs WHERE id = $1", id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job state %s", state)
		}
		time.Sleep(50 * time.Millisecond)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM blobs WHERE sha1 IS NOT NULL").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d blobs given checksums (%v) with the job off", n, err)
	}
}
