// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

// BenchmarkHotPaths measures the request paths clients hit most, through one in-process node (docs/performance.md).
// The node is set up once; every sub-benchmark runs clients in parallel (GOMAXPROCS goroutines).
func BenchmarkHotPaths(b *testing.B) {
	base := clusterWith(b, 1, func(c *config.Config) { c.Database.MaxConns = 32 })[0].url
	f := newFixture(b, base)
	get := func(url string, size int64) func(*testing.B) {
		return func(b *testing.B) {
			if size > 0 {
				b.SetBytes(size)
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if code, _, err := perfGet(url); err != nil || code != http.StatusOK {
						b.Errorf("GET %s: %d %v", url, code, err)
						return
					}
				}
			})
		}
	}
	b.Run("manifest", get(f.manifest, 0))
	b.Run("npm-packument-hit", get(f.packument, 0))
	b.Run("remote-file-hit-1MiB", get(f.remoteFile, int64(f.layerSize)))
	b.Run("blob-1MiB", get(f.layer, int64(f.layerSize)))

	// An API key on every request: resolving it and recording its use (one write per key per interval, made in the
	// background) must not slow requests down.
	mustDo(b, 201, "POST", base+"/api/v1/users", `{"username":"bench","password":"`+userPW+`"}`, admin)
	var key struct{ Secret string }
	mustDo(b, 201, "POST", base+"/api/v1/tokens", `{"name":"bench"}`, map[string]string{
		"Authorization": "Basic " + basic("bench", userPW), "Content-Type": "application/json"}).json(b, &key)
	b.Run("api-key-auth", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/auth/me", nil)
				req.Header.Set("Authorization", "Bearer "+key.Secret)
				res, err := perfClient.Do(req)
				if err != nil {
					b.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
				if res.StatusCode != http.StatusOK {
					b.Errorf("GET /api/v1/auth/me: %d", res.StatusCode)
					return
				}
			}
		})
	})

	body := make([]byte, 1<<20)
	_, _ = rand.Read(body)
	var seq atomic.Int64
	b.Run("upload-1MiB", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				// A new path each time: overwriting a few paths would measure waits on their rows.
				url := f.upload + "files/f" + strconv.FormatInt(seq.Add(1), 10) + ".bin"
				req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
				req.Header.Set("Authorization", admin["Authorization"])
				res, err := perfClient.Do(req)
				if err != nil {
					b.Error(err)
					return
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusCreated {
					b.Errorf("PUT %s: %d", url, res.StatusCode)
					return
				}
			}
		})
	})
}
