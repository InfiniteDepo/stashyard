// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

// BenchmarkUploadsOneRepository measures parallel uploads of small files to one repository through two nodes, the
// case that contends on the repository's usage counters: without a quota, and with a hard limit (checked exactly).
func BenchmarkUploadsOneRepository(b *testing.B) {
	nodes := clusterWith(b, 2, func(c *config.Config) { c.Database.MaxConns = 32 })
	body := bytes.Repeat([]byte("u"), 1024)
	for _, c := range []struct{ name, local string }{
		{"no-quota", `{}`},
		{"hard-limit", `{"quota":{"hardBytes":1000000000000}}`},
	} {
		createRepo(b, nodes[0].url, `{"name":"`+c.name+`","format":"generic","kind":"local","local":`+c.local+`}`)
		var n atomic.Int64
		b.Run(c.name, func(b *testing.B) {
			b.SetParallelism(4) // 4 x GOMAXPROCS clients
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					i := n.Add(1)
					req, _ := http.NewRequest(http.MethodPut,
						fmt.Sprintf("%s/generic/%s/f/%d", nodes[i%2].url, c.name, i), bytes.NewReader(body))
					req.Header.Set("Authorization", "Bearer "+token)
					res, err := perfClient.Do(req)
					if err != nil {
						b.Error(err)
						return
					}
					_ = res.Body.Close()
					if res.StatusCode != http.StatusCreated {
						b.Errorf("upload: %d", res.StatusCode)
						return
					}
				}
			})
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "uploads/s")
		})
	}
}
