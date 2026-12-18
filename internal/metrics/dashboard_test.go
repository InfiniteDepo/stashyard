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

// TestDashboardUsesRecordedRules: every recording rule (stashyard:...) the dashboard queries is recorded in the SLO
// rule file.
func TestDashboardUsesRecordedRules(t *testing.T) {
	dash, err := os.ReadFile("../../deploy/grafana/stashyard-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := os.ReadFile("../../deploy/helm/stashyard/files/stashyard-slo-rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	recorded := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*- record: (\S+)$`).FindAllStringSubmatch(string(rules), -1) {
		recorded[m[1]] = true
	}
	used := regexp.MustCompile(`stashyard:[a-z_]+:[a-z_0-9]+`).FindAllString(string(dash), -1)
	if len(used) == 0 {
		t.Fatal("the dashboard queries no recording rules")
	}
	for _, name := range used {
		if !recorded[name] {
			t.Errorf("dashboard queries %s, which the SLO rules do not record", name)
		}
	}
}
