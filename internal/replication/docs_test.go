// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"os"
	"regexp"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// TestObservabilityDocumentsPullMetrics: docs/observability.md has a row for each gauge the puller's collector
// describes (internal/metrics checks the rest of the page and skips these names).
func TestObservabilityDocumentsPullMetrics(t *testing.T) {
	b, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `(stashyard_[a-z0-9_]+)` \\|").FindAllStringSubmatch(string(b), -1) {
		documented[m[1]] = true
	}
	ch := make(chan *prometheus.Desc, 10)
	pullCollector{}.Describe(ch)
	close(ch)
	fq := regexp.MustCompile(`fqName: "([^"]+)"`)
	n := 0
	for d := range ch {
		m := fq.FindStringSubmatch(d.String())
		if m == nil {
			t.Fatalf("no name in %s", d)
		}
		n++
		if !documented[m[1]] {
			t.Errorf("%s is exported but has no row in docs/observability.md", m[1])
		}
	}
	if n != 6 {
		t.Errorf("the puller describes %d gauges; update otherPackages in internal/metrics/docs_test.go too", n)
	}
}
