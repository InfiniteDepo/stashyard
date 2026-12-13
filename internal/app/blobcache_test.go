// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestUnusableBlobCacheIsSkipped: the disk cache only speeds reads up, so a node whose cache path cannot be used
// starts and serves without it.
func TestUnusableBlobCacheIsSkipped(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := clusterWith(t, 1, func(c *config.Config) {
		c.Storage.Cache.Path = notADir
		c.Storage.Cache.MaxSize = repo.ByteSize(1 << 20)
	})[0]
	createRepo(t, n.url, `{"name":"files","format":"generic","kind":"local"}`)
	if r := do(t, "PUT", n.url+"/generic/files/a.txt", strings.NewReader("hello"), admin); r.code != http.StatusCreated {
		t.Fatalf("upload = %d %s", r.code, r.body)
	}
	if r := do(t, "GET", n.url+"/generic/files/a.txt", nil, admin); r.code != http.StatusOK || string(r.body) != "hello" {
		t.Errorf("download = %d %q", r.code, r.body)
	}
}
