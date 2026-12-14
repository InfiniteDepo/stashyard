// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"crypto/md5"  //nolint:gosec // G501: the checksums under test
	"crypto/sha1" //nolint:gosec // G505: the checksums under test
	"encoding/hex"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/jobs"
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
	if d := get(); d.SHA1 != "" || d.MD5 != "" {
		t.Fatalf("without checksums: %+v, want none", d)
	}

	// The job fills them.
	if _, _, err := jobs.Enqueue(ctx, nodes[1].app.Pool, "blob.checksums", struct{}{}, jobs.EnqueueOptions{}); err != nil {
		t.Fatal(err)
	}
	nodes[1].app.Queue.Kick()
	deadline := time.Now().Add(30 * time.Second)
	for {
		d := get()
		if d.SHA1 == wantSHA1 && d.MD5 == wantMD5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the job did not fill the checksums: %+v", d)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
