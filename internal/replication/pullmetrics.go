// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The replica side's gauges, reported by the node that runs the puller (the others report none): aggregate them
// with max.
var (
	descLagSeconds = prometheus.NewDesc("stashyard_replication_lag_seconds",
		"Age of the oldest change of the home a replica has not applied, as of its last pull (0 when none), by peer and repository.",
		[]string{"peer", "repository"}, nil)
	descLagEvents = prometheus.NewDesc("stashyard_replication_lag_events",
		"Changes of the home a replica has not applied, as of its last pull, by peer and repository.",
		[]string{"peer", "repository"}, nil)
	descReplicaState = prometheus.NewDesc("stashyard_replication_replica_state",
		"1 for the state each replica is in (backfill, live, stalled, diverged, paused), by peer and repository.",
		[]string{"peer", "repository", "state"}, nil)
	descPeerContact = prometheus.NewDesc("stashyard_replication_peer_last_contact_seconds",
		"Seconds since a home site last answered this site's puller, by peer.", []string{"peer"}, nil)
	descHomeOldNodes = prometheus.NewDesc("stashyard_replication_home_nodes_without_feed",
		"Nodes of a home site whose build does not write the replication feed, as the home last reported, by peer.",
		[]string{"peer"}, nil)
	descDivergence = prometheus.NewDesc("stashyard_replication_divergence_open",
		"Open divergence of a replica: changes of its home it did not apply, holds placed at it, and writes of an old "+
			"home its successor never had, by peer and repository.", []string{"peer", "repository"}, nil)
	descKept = prometheus.NewDesc("stashyard_replication_kept_paths",
		"Paths of a replica whose own version an administrator kept, which differ from the home until it changes "+
			"them, by peer and repository.", []string{"peer", "repository"}, nil)
	descLocalOldNodes = prometheus.NewDesc("stashyard_replication_nodes_without_replica",
		"Live nodes of this site whose build does not know replica repositories (they accept writes to replicas), "+
			"counted by the node that runs the puller while this site has replicas.", nil, nil)
)

// setGauge records a replica's state and lag for the gauges.
func (s *Service) setGauge(row *replicaRow) {
	s.pull.mu.Lock()
	defer s.pull.mu.Unlock()
	s.pull.gauges[row.repoID] = &gauge{peer: row.peer.Name, repository: row.name, state: row.state,
		lagEvents: row.lagEvents, oldest: row.oldest, divergence: row.divergence, kept: row.kept}
}

// PullCollector reports the replica side's gauges while this node runs the puller.
func (s *Service) PullCollector() prometheus.Collector { return pullCollector{s} }

type pullCollector struct{ s *Service }

func (c pullCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descLagSeconds, descLagEvents, descReplicaState, descPeerContact, descHomeOldNodes, descLocalOldNodes, descDivergence, descKept} {
		ch <- d
	}
}

func (c pullCollector) Collect(ch chan<- prometheus.Metric) {
	p := c.s.pull
	if !p.leading.Load() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, g := range p.gauges {
		lag := 0.0
		if g.lagEvents > 0 && g.oldest != nil {
			lag = max(now.Sub(*g.oldest).Seconds(), 0)
		}
		ch <- prometheus.MustNewConstMetric(descLagSeconds, prometheus.GaugeValue, lag, g.peer, g.repository)
		ch <- prometheus.MustNewConstMetric(descLagEvents, prometheus.GaugeValue, float64(g.lagEvents), g.peer, g.repository)
		ch <- prometheus.MustNewConstMetric(descReplicaState, prometheus.GaugeValue, 1, g.peer, g.repository, g.state)
		ch <- prometheus.MustNewConstMetric(descDivergence, prometheus.GaugeValue, float64(g.divergence), g.peer, g.repository)
		ch <- prometheus.MustNewConstMetric(descKept, prometheus.GaugeValue, float64(g.kept), g.peer, g.repository)
	}
	for peer, at := range p.contact {
		ch <- prometheus.MustNewConstMetric(descPeerContact, prometheus.GaugeValue, max(now.Sub(at).Seconds(), 0), peer)
	}
	for peer, n := range p.oldNodes {
		ch <- prometheus.MustNewConstMetric(descHomeOldNodes, prometheus.GaugeValue, float64(n), peer)
	}
	if len(p.gauges) > 0 {
		ch <- prometheus.MustNewConstMetric(descLocalOldNodes, prometheus.GaugeValue, float64(p.localOld))
	}
}
