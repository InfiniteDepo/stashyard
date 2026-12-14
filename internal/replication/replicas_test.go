// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"errors"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/system"
)

// A repository becomes a replica only once every live node knows replicas: a node of an earlier release would accept
// writes to it (which the reconcile would then trash) and drop local.replica when it updates the repository. A node
// of an earlier release started afterwards shows in the status.
func TestReplicaNeedsEveryNode(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "hq", URL: "https://registry.example.org",
		Key: "syr_" + strings.Repeat("a", 40)}, "test"); err != nil {
		t.Fatal(err)
	}
	node := func(id string, features []string, build string) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, `INSERT INTO nodes (id, version, commit, started_at, last_seen, features, features_build)
			VALUES ($1, 'v2.0.0', 'abc', now(), now(), $2, $3)
			ON CONFLICT (id) DO UPDATE SET features = excluded.features, features_build = excluded.features_build`,
			id, features, build); err != nil {
			t.Fatal(err)
		}
	}
	replica := func(name string) *repo.Repository {
		return &repo.Repository{Name: name, Format: "generic", Kind: repo.Local,
			Local: &repo.LocalConfig{Replica: &repo.Replica{Peer: "hq"}}}
	}
	node("old-node", []string{system.FeatureReplication}, "v2.0.0 abc") // part (a): the feed, but not replicas
	if _, err := e.repos.Create(ctx, replica("mirror")); !errors.Is(err, httpx.ErrConflict) || !strings.Contains(err.Error(), "old-node") {
		t.Fatalf("creating a replica with a node that does not know replicas: %v", err)
	}
	plain := &repo.Repository{Name: "plain", Format: "generic", Kind: repo.Local, Local: &repo.LocalConfig{}}
	if _, err := e.repos.Create(ctx, plain); err != nil {
		t.Fatal(err)
	}
	if _, err := e.repos.Update(ctx, "plain", replica("plain")); !errors.Is(err, httpx.ErrConflict) {
		t.Fatalf("converting a repository into a replica: %v", err)
	}
	node("old-node", []string{system.FeatureReplication, system.FeatureReplica}, "v2.0.0 abc")
	if _, err := e.repos.Create(ctx, replica("mirror")); err != nil {
		t.Fatalf("every node knows replicas: %v", err)
	}
	if st, err := e.svc.Replica(ctx, "mirror"); err != nil || st.SiteWarning != "" {
		t.Fatalf("status = %+v, %v", st, err)
	}
	// A node of an earlier release started afterwards: the replica is not refused changes, but the status warns.
	node("late-node", []string{system.FeatureReplication}, "v2.0.0 abc")
	rp, _ := e.repos.Get(ctx, "mirror")
	rp.Description = "changed"
	if _, err := e.repos.Update(ctx, "mirror", rp); err != nil {
		t.Errorf("updating an existing replica: %v", err)
	}
	if st, err := e.svc.Replica(ctx, "mirror"); err != nil || !strings.Contains(st.SiteWarning, "late-node") {
		t.Errorf("status = %+v, %v; want a warning naming late-node", st, err)
	}
}
