// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// TestDashboardUsesExportedMetrics: every Stashyard metric the example Grafana dashboard queries exists.
func TestDashboardUsesExportedMetrics(t *testing.T) {
	b, err := os.ReadFile("../../deploy/grafana/stashyard-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	ch := make(chan *prometheus.Desc, 1000)
	for _, c := range all {
		c.Describe(ch)
	}
	(&Collector{}).Describe(ch)
	close(ch)
	fq := regexp.MustCompile(`fqName: "([^"]+)"`)
	for d := range ch {
		if m := fq.FindStringSubmatch(d.String()); m != nil {
			known[m[1]] = true
		}
	}

	used := regexp.MustCompile(`stashyard_[a-z_]+`).FindAllString(string(b), -1)
	if len(used) == 0 {
		t.Fatal("the dashboard queries no stashyard metrics")
	}
	for _, name := range used {
		base := name
		for _, s := range []string{"_bucket", "_count", "_sum"} {
			base = strings.TrimSuffix(base, s)
		}
		if !known[name] && !known[base] {
			t.Errorf("dashboard queries %s, which is not exported", name)
		}
	}
}
