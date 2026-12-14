// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestPullSkipsAnUnreachablePeer: a home that takes connections and never answers (a cut link drops packets) fails
// the first of its replicas' pulls in a round after the peer timeout, and a probe of its info after another; its
// other replicas fail in the same round at once, with the same error, rather than one timeout each. So a partition shows on every replica of the peer within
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
	if took := time.Since(start); took >= 3*timeout {
		t.Errorf("a round of pulls from an unreachable peer took %s: more than one timeout and the probe (%s each)",
			took, timeout)
	}
	if bound := PartitionDetectionBound(timeout, e.svc.opts.PullInterval); bound != 4*timeout+e.svc.opts.PullInterval {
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

// TestPullSlowRepository: one repository whose pages come slower than the peer timeout fails its own replica's pull,
// but the peer answers a probe of its info: its other replicas are pulled as usual in the same round, not skipped.
func TestPullSlowRepository(t *testing.T) {
	e := newEnv(t)
	const timeout = 500 * time.Millisecond
	e.svc.opts.AllowInsecureHTTP, e.svc.opts.PeerTimeout = true, timeout
	stop := make(chan struct{})
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderProtocol, "1")
		switch {
		case strings.HasSuffix(r.URL.Path, "/info"):
			_ = json.NewEncoder(w).Encode(Info{Peer: "dr", Versions: []int{Protocol}, Events: Events,
				NodesWithoutFeed: []string{}})
		case strings.Contains(r.URL.Path, "/repositories/slow"):
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(ErrorBody{Error: "repository fast not found", Code: CodeNotFound})
		}
	}))
	t.Cleanup(home.Close)
	t.Cleanup(func() { close(stop) })
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "hq", URL: home.URL, Key: "syr_" + strings.Repeat("a", 40)},
		"test"); err != nil {
		t.Fatal(err)
	}
	for name, homeRepo := range map[string]string{"a-slow": "slow", "b-fast": "fast"} {
		if _, err := e.repos.Create(ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Local,
			Local: &repo.LocalConfig{Replica: &repo.Replica{Peer: "hq", Repository: homeRepo}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.PullOnce(ctx); err != nil {
		t.Fatal(err)
	}
	slow, err := e.svc.Replica(ctx, "a-slow")
	if err != nil {
		t.Fatal(err)
	}
	fast, err := e.svc.Replica(ctx, "b-fast")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(slow.LastError, "timeout") {
		t.Errorf("the slow repository's replica: %q", slow.LastError)
	}
	if strings.Contains(fast.LastError, "was not tried") || !strings.Contains(fast.LastError, "not found") {
		t.Errorf("the other replica of the peer was not pulled: %q", fast.LastError)
	}
}
