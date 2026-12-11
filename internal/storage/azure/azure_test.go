// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"os"
	"testing"

	"github.com/infinitedepo/stashyard/internal/storage/storagetest"
)

// TestConformance runs against Azurite (or a real account). CI and test/services/up.sh provide Azurite.
func TestConformance(t *testing.T) {
	cs := os.Getenv("STASHYARD_TEST_AZURE_CONNECTION_STRING")
	if cs == "" {
		t.Skip("STASHYARD_TEST_AZURE_CONNECTION_STRING not set; run test/services/up.sh")
	}
	d, err := New(context.Background(), Config{
		ConnectionString: cs,
		Container:        "stashyard-test",
		Prefix:           "test/",
		CreateContainer:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	storagetest.Run(t, d)

	// Small blocks so objects span several blocks.
	d.blockSize = 1 << 20
	t.Run("SmallBlocks", func(t *testing.T) { storagetest.Run(t, d) })
}

func TestNewValidation(t *testing.T) {
	if _, err := New(context.Background(), Config{}); err == nil {
		t.Error("New without container should fail")
	}
	if _, err := New(context.Background(), Config{Container: "c"}); err == nil {
		t.Error("New without connection string or account URL should fail")
	}
}
