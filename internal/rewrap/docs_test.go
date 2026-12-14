// SPDX-License-Identifier: Apache-2.0

package rewrap

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// TestObservabilityDocumentsSecretsMetrics: docs/observability.md has a row for each metric the secrets collector
// describes, and its stashyard_secrets_ rows name only those (internal/metrics checks the rest of the page).
func TestObservabilityDocumentsSecretsMetrics(t *testing.T) {
	b, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `(stashyard_secrets_[a-z0-9_]+)` \\|").FindAllStringSubmatch(string(b), -1) {
		documented[m[1]] = true
	}
	ch := make(chan *prometheus.Desc, 10)
	(&Collector{}).Describe(ch)
	close(ch)
	fq := regexp.MustCompile(`fqName: "([^"]+)"`)
	described := map[string]bool{}
	for d := range ch {
		m := fq.FindStringSubmatch(d.String())
		if m == nil {
			t.Fatalf("no name in %s", d)
		}
		if !strings.HasPrefix(m[1], "stashyard_secrets_") {
			t.Errorf("%s: internal/metrics' documentation test skips only stashyard_secrets_ names", m[1])
		}
		described[m[1]] = true
		if !documented[m[1]] {
			t.Errorf("%s is exported but has no row in docs/observability.md", m[1])
		}
	}
	for name := range documented {
		if !described[name] {
			t.Errorf("docs/observability.md documents %s, which is not exported", name)
		}
	}
}
