// SPDX-License-Identifier: Apache-2.0

//go:build live

package live

import (
	"strings"
	"testing"
	"time"
)

// TestSingleFetch covers the single-flight rule on its own, without the stack: which sequences of upstream requests
// for one file count as one fetch with retries.
func TestSingleFetch(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	ok := func(seq int64, start, end int) logEntry {
		return logEntry{Seq: seq, Method: "GET", Start: at(start), End: at(end), Status: 200, Length: 10, Bytes: 10, Complete: true}
	}
	cancelled := func(seq int64, start, end int) logEntry {
		return logEntry{Seq: seq, Method: "GET", Start: at(start), End: at(end), Status: 502, Error: "context canceled", Length: -1}
	}
	status := func(seq int64, start, end, code int) logEntry {
		return logEntry{Seq: seq, Method: "GET", Start: at(start), End: at(end), Status: code, Length: 0, Complete: true}
	}
	short := func(seq int64, start, end int) logEntry {
		return logEntry{Seq: seq, Method: "GET", Start: at(start), End: at(end), Status: 200, Length: 10, Bytes: 4}
	}
	for _, c := range []struct {
		name    string
		reqs    []logEntry
		retries int
		err     string // a substring of the error, or "" for none
	}{
		{"none", nil, 0, "asked 0 times"},
		{"one", []logEntry{ok(1, 0, 50)}, 0, ""},
		{"two concurrent successes", []logEntry{ok(1, 0, 50), ok(2, 5, 60)}, 0, "had not failed"},
		{"two successes one after the other", []logEntry{ok(1, 0, 50), ok(2, 400, 450)}, 0, "had not failed"},
		{"a failure, then a retry after the backoff", []logEntry{cancelled(1, 0, 30000), ok(2, 30250, 30300)}, 1, ""},
		{"a 503, then a retry", []logEntry{status(1, 0, 10, 503), ok(2, 260, 300)}, 1, ""},
		{"a 404 is no failure to retry", []logEntry{status(1, 0, 10, 404), ok(2, 260, 300)}, 0, "had not failed"},
		{"a short body, then a resume", []logEntry{short(1, 0, 30000), ok(2, 30001, 30050)}, 1, ""},
		{"two failures, then a success", []logEntry{cancelled(1, 0, 100), status(2, 400, 410, 500), ok(3, 900, 950)}, 2, ""},
		{"a retry while the failed request still ran", []logEntry{cancelled(1, 0, 5000), ok(2, 1000, 1100)}, 0, "had not ended"},
		{"the proxy noticing the drop within the grace", []logEntry{cancelled(1, 0, 1200), ok(2, 1000, 1100)}, 1, ""},
		// A duplicate fetch started alongside the first and cancelled: it ends within the grace of the next
		// request, but started too soon after the one before it to be a retry.
		{"a cancelled duplicate inside the grace window", []logEntry{cancelled(1, 0, 600), ok(2, 100, 700)}, 0, "had started only 100ms before"},
		{"overlapping requests, the first cancelled at once", []logEntry{cancelled(1, 0, 20), ok(2, 10, 60)}, 0, "had started only 10ms before"},
	} {
		t.Run(c.name, func(t *testing.T) {
			retries, err := singleFetch(c.reqs)
			switch {
			case c.err == "" && err != nil:
				t.Errorf("error %v, want none", err)
			case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
				t.Errorf("error %v, want one with %q", err, c.err)
			case c.err == "" && len(retries) != c.retries:
				t.Errorf("retries %q, want %d", retries, c.retries)
			}
		})
	}
}
