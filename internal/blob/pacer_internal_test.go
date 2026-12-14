// SPDX-License-Identifier: Apache-2.0

package blob

import (
	"bytes"
	"context"
	"io"
	"testing"
	"testing/iotest"
	"time"
)

// fakePacer is a pacer on a fake clock: sleeping moves the clock, and the sleeps are recorded.
func fakePacer(rate int64) (*pacer, *time.Duration, func(time.Duration)) {
	p := newPacer(rate)
	now := time.Unix(1_000_000, 0)
	var slept time.Duration
	p.now = func() time.Time { return now }
	p.sleep = func(_ context.Context, d time.Duration) error {
		slept += d
		now = now.Add(d)
		return nil
	}
	return p, &slept, func(d time.Duration) { now = now.Add(d) }
}

func TestPacerHoldsRate(t *testing.T) {
	p, slept, _ := fakePacer(1000)
	for range 10 {
		if err := p.wait(context.Background(), 500); err != nil {
			t.Fatal(err)
		}
	}
	// 5000 bytes at 1000 B/s from an empty bucket: 5 s.
	if *slept < 4900*time.Millisecond || *slept > 5100*time.Millisecond {
		t.Fatalf("slept %s for 5000 bytes at 1000 B/s, want 5 s", *slept)
	}
}

// Idle time does not build up into a burst: the bucket holds at most one second of reading.
func TestPacerCapsBurst(t *testing.T) {
	p, slept, advance := fakePacer(1000)
	if err := p.wait(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	advance(time.Hour) // a long pause (queries, an idle stretch)
	*slept = 0
	for range 5 {
		if err := p.wait(context.Background(), 1000); err != nil {
			t.Fatal(err)
		}
	}
	// One second's worth is banked; the other 4000 bytes wait 4 s.
	if *slept < 3900*time.Millisecond || *slept > 4100*time.Millisecond {
		t.Fatalf("slept %s for 5000 bytes after an hour idle, want 4 s", *slept)
	}
}

// The bytes paid for when the blob was opened are not paid again as they are read.
func TestPacedReaderPrepaid(t *testing.T) {
	p, slept, _ := fakePacer(1000)
	r := &pacedReader{ctx: context.Background(), r: bytes.NewReader(make([]byte, 3000)), p: p, prepaid: 1000}
	if n, err := io.Copy(io.Discard, iotest.OneByteReader(r)); err != nil || n != 3000 {
		t.Fatalf("read %d, %v", n, err)
	}
	// 2000 bytes owed at 1000 B/s from an empty bucket: 2 s.
	if *slept < 1900*time.Millisecond || *slept > 2100*time.Millisecond {
		t.Fatalf("slept %s for 3000 bytes with 1000 prepaid, want 2 s", *slept)
	}
}

func TestPacerUnlimited(t *testing.T) {
	p, slept, _ := fakePacer(0)
	if err := p.wait(context.Background(), 1<<40); err != nil || *slept != 0 {
		t.Fatalf("an unlimited pacer slept %s (%v)", *slept, err)
	}
}

func TestRemainingFraction(t *testing.T) {
	for _, tc := range []struct {
		cursor string
		want   float64
	}{
		{"", 1},
		{"sha256:", 1},
		{"sha256:7fffffff" + "00", 0.5},
		{"sha256:ffffffff" + "00", 0},
		{"sha256:zzzzzzzz", 1},
	} {
		if got := remainingFraction(tc.cursor); got < tc.want-0.001 || got > tc.want+0.001 {
			t.Errorf("remainingFraction(%q) = %v, want %v", tc.cursor, got, tc.want)
		}
	}
}
