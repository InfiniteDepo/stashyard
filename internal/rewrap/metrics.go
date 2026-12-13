// SPDX-License-Identifier: Apache-2.0

package rewrap

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

var descOldKeys = prometheus.NewDesc("stashyard_secrets_on_old_keys",
	"Stored secrets sealed with a master key other than the current one, by key ID (unknown: values from before key "+
		"IDs that no configured key opens). A previous key can be removed once its count is 0.", []string{"key_id"}, nil)

var descUnreadable = prometheus.NewDesc("stashyard_secrets_unreadable",
	"Stored secrets that could not be read (a sealed file's blob unreadable) or parsed: the keys they need are "+
		"unknown, so no previous key should be removed while this is above 0.", nil, nil)

// Collector reports stashyard_secrets_on_old_keys and stashyard_secrets_unreadable. It reads every stored secret, so it refreshes in the background
// (metrics.RefreshInterval), never in a scrape.
type Collector struct {
	s   *Store
	log *slog.Logger

	mu         sync.Mutex
	at         time.Time
	byKey      map[string]int
	unreadable int
}

// Collector returns the store's metrics collector.
func (s *Store) Collector() *Collector { return &Collector{s: s, log: s.log} }

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descOldKeys
	ch <- descUnreadable
}

// Collect implements prometheus.Collector. Every previous key has a series, 0 once nothing needs it.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	at, byKey, unreadable := c.at, c.byKey, c.unreadable
	c.mu.Unlock()
	if at.IsZero() {
		return
	}
	ch <- prometheus.MustNewConstMetric(descUnreadable, prometheus.GaugeValue, float64(unreadable))
	for id, n := range byKey {
		ch <- prometheus.MustNewConstMetric(descOldKeys, prometheus.GaugeValue, float64(n), id)
	}
}

// Refresh counts the stored secrets on old keys. On an error the previous counts are kept.
func (c *Collector) Refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	st, err := c.s.Status(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("metrics: count secrets by master key", "err", err)
		}
		return
	}
	byKey := st.OnOldKeys()
	for _, id := range c.s.box.PreviousKeyIDs() {
		byKey[id] += 0
	}
	c.mu.Lock()
	c.byKey, c.unreadable, c.at = byKey, st.Unreadable, time.Now()
	c.mu.Unlock()
}

// Run refreshes now and then about every metrics.RefreshInterval until ctx ends.
func (c *Collector) Run(ctx context.Context) {
	for {
		c.Refresh(ctx)
		wait := metrics.RefreshInterval + time.Duration(rand.Int64N(int64(metrics.RefreshInterval/5))) //nolint:gosec // G404: jitter, not security
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
