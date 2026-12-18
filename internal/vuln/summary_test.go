// SPDX-License-Identifier: Apache-2.0
package vuln_test

import (
	"context"
	"log/slog"
	"net/url"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// TestEventSummaryUTCBuckets checks that the summary's buckets are UTC days and hours even when the database
// session runs in another time zone (here 13 hours ahead in December, so local and UTC days differ).
func TestEventSummaryUTCBuckets(t *testing.T) {
	ctx := context.Background()
	u, err := url.Parse(dbtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("timezone", "Pacific/Auckland")
	u.RawQuery = q.Encode()
	pool, err := db.Open(ctx, db.Config{URL: u.String()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(pool) })
	if err := db.Migrate(ctx, pool, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	var tz string
	if err := pool.QueryRow(ctx, `SELECT current_setting('TimeZone')`).Scan(&tz); err != nil || tz != "Pacific/Auckland" {
		t.Fatalf("session time zone %q, %v", tz, err)
	}
	// 10:30 and 11:30 UTC on 10 December are 23:30 on the 10th and 00:30 on the 11th in Auckland.
	for _, at := range []string{"2026-12-10T10:30:00Z", "2026-12-10T11:30:00Z", "2026-12-11T01:00:00Z"} {
		if _, err := pool.Exec(ctx, `INSERT INTO vuln_events (at, repository, path, outcome) VALUES ($1, 'js', 'a',
			'blocked')`, at); err != nil {
			t.Fatal(err)
		}
	}
	st := vuln.NewStore(pool)
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	days, err := st.EventSummary(ctx, "", "day", since)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		start   string
		blocked int
	}{{"2026-12-10T00:00:00Z", 2}, {"2026-12-11T00:00:00Z", 1}}
	if len(days) != len(want) {
		t.Fatalf("day buckets %+v", days)
	}
	for i, w := range want {
		if got := days[i].Start.UTC().Format(time.RFC3339); got != w.start || days[i].Blocked != w.blocked {
			t.Errorf("bucket %d: %s %d, want %s %d", i, got, days[i].Blocked, w.start, w.blocked)
		}
	}

	hours, err := st.EventSummary(ctx, "", "hour", since)
	if err != nil {
		t.Fatal(err)
	}
	if len(hours) != 3 || hours[0].Start.UTC().Format(time.RFC3339) != "2026-12-10T10:00:00Z" {
		t.Errorf("hour buckets %+v", hours)
	}
}
