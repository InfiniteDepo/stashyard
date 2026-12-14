// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// exported returns the name of every Stashyard metric a node's registry serves (NewRegistry): the process-wide
// metrics, the database package's, and the Collector's gauges.
func exported(t *testing.T) map[string]bool {
	t.Helper()
	ch := make(chan *prometheus.Desc, 1000)
	for _, c := range all {
		c.Describe(ch)
	}
	(&Collector{}).Describe(ch)
	close(ch)
	fq := regexp.MustCompile(`fqName: "([^"]+)"`)
	names := map[string]bool{}
	for d := range ch {
		if m := fq.FindStringSubmatch(d.String()); m != nil {
			names[m[1]] = true
		}
	}
	if len(names) == 0 {
		t.Fatal("no metrics described")
	}
	return names
}

// otherPackages are the name prefixes of metrics that collectors outside this package describe, which their own
// packages' tests check against docs/observability.md (internal/rewrap: the secrets collector; internal/replication:
// the puller's gauges). Importing those packages here would be an import cycle.
var otherPackages = []string{"stashyard_secrets_", "stashyard_replication_lag_", "stashyard_replication_replica_state",
	"stashyard_replication_peer_last_contact_seconds", "stashyard_replication_home_nodes_without_feed",
	"stashyard_replication_nodes_without_replica", "stashyard_replication_divergence_open",
	"stashyard_replication_kept_paths"}

// TestObservabilityDocumentsEveryMetric: docs/observability.md lists every exported Stashyard metric, in a table
// row of its own, and lists no metric that is not exported.
func TestObservabilityDocumentsEveryMetric(t *testing.T) {
	b, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `(stashyard_[a-z0-9_]+)` \\|").FindAllStringSubmatch(string(b), -1) {
		documented[m[1]] = true
	}
	known := exported(t)
	for _, name := range slices.Sorted(maps.Keys(known)) {
		if !documented[name] {
			t.Errorf("%s is exported but has no row in docs/observability.md", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(documented)) {
		if !known[name] && !slices.ContainsFunc(otherPackages, func(p string) bool { return strings.HasPrefix(name, p) }) {
			t.Errorf("docs/observability.md documents %s, which is not exported", name)
		}
	}
}
