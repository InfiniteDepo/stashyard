// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestPullSkipsAnUnreachablePeer: a home that takes connections and never answers (a cut link drops packets) fails
// the first of its replicas' pulls in a round after the peer timeout; its other replicas fail in the same round at
// once, with the same error, rather than one timeout each. So a partition shows on every replica of the peer within
// PartitionDetectionBound, however many there are.
func TestPullSkipsAnUnreachablePeer(t *testing.T) {
	e := newEnv(t)
	const timeout = 500 * time.Millisecond
	e.svc.opts.AllowInsecureHTTP, e.svc.opts.PeerTimeout = true, timeout
	stop := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(silent.Close)
	t.Cleanup(func() { close(stop) })
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "hq", URL: silent.URL, Key: "syr_" + strings.Repeat("a", 40)},
		"test"); err != nil {
		t.Fatal(err)
	}
	names := []string{"one", "two", "three", "four"}
	for _, name := range names {
		if _, err := e.repos.Create(ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Local,
			Local: &repo.LocalConfig{Replica: &repo.Replica{Peer: "hq", Repository: "files"}}}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if _, err := e.svc.PullOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took >= 2*timeout {
		t.Errorf("a round of pulls from an unreachable peer took %s: more than one peer timeout (%s)", took, timeout)
	}
	if bound := PartitionDetectionBound(timeout, e.svc.opts.PullInterval); bound != 3*timeout+e.svc.opts.PullInterval {
		t.Errorf("PartitionDetectionBound = %s", bound)
	}
	skipped := 0
	for _, name := range names {
		st, err := e.svc.Replica(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if st.LastError == "" {
			t.Errorf("%s shows no error after the round", name)
		}
		if strings.Contains(st.LastError, "was not tried") {
			skipped++
		}
	}
	if skipped != len(names)-1 {
		t.Errorf("%d replicas were skipped in the round, want %d", skipped, len(names)-1)
	}
}
