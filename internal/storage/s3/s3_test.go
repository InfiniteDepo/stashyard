// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"context"
	"os"
	"testing"

	"github.com/infinitedepo/stashyard/internal/storage/storagetest"
)

// TestConformance runs against a real S3-compatible store. CI and test/services/up.sh provide one (Garage).
func TestConformance(t *testing.T) {
	endpoint := os.Getenv("STASHYARD_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("STASHYARD_TEST_S3_ENDPOINT not set; run test/services/up.sh")
	}
	d, err := New(context.Background(), Config{
		Endpoint:        endpoint,
		Region:          os.Getenv("STASHYARD_TEST_S3_REGION"),
		Bucket:          os.Getenv("STASHYARD_TEST_S3_BUCKET"),
		AccessKeyID:     os.Getenv("STASHYARD_TEST_S3_ACCESS_KEY_ID"),
		SecretAccessKey: os.Getenv("STASHYARD_TEST_S3_SECRET_ACCESS_KEY"),
		UsePathStyle:    true,
		Prefix:          "test/",
	})
	if err != nil {
		t.Fatal(err)
	}
	storagetest.Run(t, d)

	// The suite's largest object is smaller than the default part size; shrink parts to the S3 minimum (5 MiB)
	// so multipart uploads are exercised too.
	d.partSize = 5 << 20
	t.Run("Multipart", func(t *testing.T) { storagetest.Run(t, d) })
}

func TestNewRequiresBucket(t *testing.T) {
	if _, err := New(context.Background(), Config{}); err == nil {
		t.Error("New without bucket should fail")
	}
}
