// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

// metric returns the value of the series whose name is name and whose labels include every one of labels
// (written as `key="value"`), summed over matching series, and whether any matched.
func metric(text, name string, labels ...string) (float64, bool) {
	var sum float64
	found := false
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, name) {
			continue
		}
		rest := line[len(name):]
		if rest == "" || (rest[0] != '{' && rest[0] != ' ') {
			continue // a longer name sharing the prefix
		}
		ok := true
		for _, l := range labels {
			if !strings.Contains(rest, l) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		v, err := strconv.ParseFloat(rest[strings.LastIndexByte(rest, ' ')+1:], 64)
		if err != nil {
			continue
		}
		sum += v
		found = true
	}
	return sum, found
}

// TestMetrics downloads through a remote repository twice (a miss, then a hit) and checks the scrape has the
// request, cache, upstream, storage, pool, job and runtime series.
func TestMetrics(t *testing.T) {
	n := cluster(t, 1)[0]
	up := newUpstream(t)
	payload := []byte(strings.Repeat("metrics", 1000))
	up.files["/pkg/m-1.0.tgz"] = payload
	createRepo(t, n.url, fmt.Sprintf(`{"name":"metrics-proxy","format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`, up.URL))

	for range 2 {
		if r := do(t, "GET", n.url+"/generic/metrics-proxy/pkg/m-1.0.tgz", nil, nil); r.code != 200 {
			t.Fatalf("download = %d", r.code)
		}
	}
	if r := do(t, "GET", n.url+"/generic/metrics-proxy/pkg/missing.tgz", nil, nil); r.code != 404 {
		t.Fatalf("missing = %d", r.code)
	}

	r := do(t, "GET", n.url+"/metrics", nil, nil)
	if r.code != 200 || !strings.HasPrefix(r.hdr.Get("Content-Type"), "text/plain") {
		t.Fatalf("/metrics = %d %s", r.code, r.hdr.Get("Content-Type"))
	}
	text := string(r.body)
	host := strings.TrimPrefix(up.URL, "http://")
	for _, c := range []struct {
		name   string
		labels []string
		min    float64
	}{
		{"stashyard_http_requests_total", []string{`handler="format"`, `format="generic"`, `repository="metrics-proxy"`, `kind="remote"`, `method="GET"`, `code="200"`}, 2},
		{"stashyard_http_requests_total", []string{`repository="metrics-proxy"`, `code="404"`}, 1},
		{"stashyard_http_requests_total", []string{`handler="api"`, `method="POST"`, `code="201"`}, 1},
		{"stashyard_http_request_duration_seconds_count", []string{`handler="format"`, `format="generic"`, `kind="remote"`}, 3},
		{"stashyard_http_response_bytes_total", []string{`format="generic"`}, float64(2 * len(payload))},
		{"stashyard_cache_requests_total", []string{`repository="metrics-proxy"`, `result="miss"`}, 1},
		{"stashyard_cache_requests_total", []string{`repository="metrics-proxy"`, `result="hit"`}, 1},
		{"stashyard_upstream_requests_total", []string{`host="` + host + `"`, `result="200"`}, 1},
		{"stashyard_upstream_requests_total", []string{`host="` + host + `"`, `result="404"`}, 1},
		{"stashyard_upstream_fetches_total", []string{`host="` + host + `"`, `result="ok"`}, 1},
		{"stashyard_upstream_fetches_total", []string{`host="` + host + `"`, `result="not_found"`}, 1},
		{"stashyard_upstream_received_bytes_total", []string{`host="` + host + `"`}, float64(len(payload))},
		{"stashyard_upstream_request_duration_seconds_count", []string{`host="` + host + `"`}, 2},
		{"stashyard_storage_operations_total", []string{`operation="put"`, `result="ok"`}, 1},
		{"stashyard_storage_operations_total", []string{`operation="get"`, `result="ok"`}, 2},
		{"stashyard_storage_written_bytes_total", nil, float64(len(payload))},
		{"stashyard_db_pool_max_connections", nil, 1},
		{"stashyard_db_pool_acquires_total", nil, 1},
		{"stashyard_storage_stored_bytes", nil, float64(len(payload))},
		{"stashyard_repository_bytes", []string{`repository="metrics-proxy"`, `kind="remote"`}, float64(len(payload))},
		{"stashyard_build_info", nil, 1},
		{"stashyard_jobs_oldest_queued_seconds", nil, 0},
		{"go_goroutines", nil, 1},
		{"go_memstats_heap_inuse_bytes", nil, 1},
	} {
		v, ok := metric(text, c.name, c.labels...)
		if !ok || v < c.min {
			t.Errorf("%s%v = %v (found %v), want at least %v", c.name, c.labels, v, ok, c.min)
		}
	}
}

// TestMetricsSettings: a token protects /metrics, and metrics can be turned off.
func TestMetricsSettings(t *testing.T) {
	nodes := clusterWith(t, 1, func(c *config.Config) { c.Metrics.Token = "scrape-secret" })
	if r := do(t, "GET", nodes[0].url+"/metrics", nil, nil); r.code != 401 {
		t.Errorf("no token = %d", r.code)
	}
	if r := do(t, "GET", nodes[0].url+"/metrics", nil, map[string]string{"Authorization": "Bearer wrong"}); r.code != 401 {
		t.Errorf("wrong token = %d", r.code)
	}
	if r := do(t, "GET", nodes[0].url+"/metrics", nil, map[string]string{"Authorization": "Bearer scrape-secret"}); r.code != 200 ||
		!strings.Contains(string(r.body), "stashyard_build_info") {
		t.Errorf("token = %d", r.code)
	}

	off := clusterWith(t, 1, func(c *config.Config) { c.Metrics.Enabled = false })
	if r := do(t, "GET", off[0].url+"/metrics", nil, nil); r.code == 200 {
		t.Errorf("disabled /metrics = %d", r.code)
	}
}
