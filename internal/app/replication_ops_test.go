// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// divergenceEntry is the part of a divergence entry the tests read.
type divergenceEntry struct {
	ID          int64
	Path        string
	Reason      string
	HomeDigest  string
	LocalDigest string
	Resolution  string
	Kept        bool
}

func divergence(t *testing.T, base, query string) []divergenceEntry {
	t.Helper()
	var l struct{ Entries []divergenceEntry }
	mustDo(t, 200, "GET", base+"/api/v1/replication/divergence?"+query, "", admin).json(t, &l)
	return l.Entries
}

// pairBack lets the home site pull from the replica site, for demoting the home once the replica is promoted: the
// replica site makes a replication key for the home's peer entry there, and the home stores it with the replica
// site's url under its own entry for the replica site. Both entries already share the pair's link key.
func pairBack(t *testing.T, home, replica string) {
	t.Helper()
	secret := replicationKey(t, replica, "home")
	in, _ := json.Marshal(map[string]string{"url": replica, "key": secret})
	mustDo(t, 200, "PUT", home+"/api/v1/replication/peers/dr", string(in), admin)
}

// waitReplica waits until the replica's status satisfies cond.
func waitReplica(t *testing.T, base, name, what string, cond func(replicaOpsStatus) bool) replicaOpsStatus {
	t.Helper()
	var st replicaOpsStatus
	waitUntil(t, what, func() (bool, string) {
		mustDo(t, 200, "GET", base+"/api/v1/replication/replicas/"+name, "", admin).json(t, &st)
		return cond(st), fmt.Sprintf("%+v", st)
	})
	return st
}

type replicaOpsStatus struct {
	State          string
	Cursor         int64
	LastError      string
	HomeEpoch      int64
	HomeFencedSeq  *int64
	Promotable     bool
	OpenDivergence int64
	KeptPaths      int64
}

// TestReplicationPlannedSwitchover moves a repository's home to the replica's site: refused while a node of an
// earlier release serves, or before the home is fenced; the fence makes the home read-only (and refuses, in the
// committing transaction, a write a node let through on a stale definition); the replica is promoted once it has
// applied up to the fence, with a higher epoch, and writable; the old home is demoted to a replica of it, with
// nothing to list as divergence, and follows it.
func TestReplicationPlannedSwitchover(t *testing.T) {
	home, replica := replicaSite(t), replicaSite(t)
	h, r := home.url, replica.url
	ctx := context.Background()
	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "a1", admin)
	pairSites(t, h, r, "")
	createRepo(t, r, `{"name":"mirror","format":"generic","kind":"local","local":{"replica":{"peer":"home","repository":"files"}}}`)
	waitBody(t, r+"/generic/mirror/a.txt", 200, "a1")
	waitReplica(t, r, "mirror", "live", func(s replicaOpsStatus) bool { return s.State == "live" && s.HomeEpoch == 1 })

	// A node of an earlier release, which would accept writes to a fenced repository, blocks fencing and promotion.
	if _, err := home.app.Pool.Exec(ctx, `INSERT INTO nodes (id, version, commit, started_at, features, features_build)
		VALUES ('node-old', 'v0.9.0', 'abc', now(), '{replication,replica}', 'v0.9.0 abc')`); err != nil {
		t.Fatal(err)
	}
	if res := mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/fence", "", admin); !strings.Contains(string(res.body), "node-old") {
		t.Errorf("the refusal does not name the old node: %s", res.body)
	}
	if _, err := home.app.Pool.Exec(ctx, `DELETE FROM nodes WHERE id = 'node-old'`); err != nil {
		t.Fatal(err)
	}

	// A demotion that cannot go ahead changes nothing: it does not fence the home. Here the peer is unknown, the
	// definition invalid, or the peer one this site cannot pull from yet.
	for _, body := range []string{`{"peer":"drr"}`, `{"peer":"dr","include":["**.jar"]}`, `{"peer":"dr","repository":"no/such"}`, `{"peer":"dr"}`} {
		mustDo(t, 400, "POST", h+"/api/v1/replication/homes/files/demote", body, admin)
	}
	var unfenced struct{ FencedAt *string }
	if mustDo(t, 200, "GET", h+"/api/v1/replication/homes/files", "", admin).json(t, &unfenced); unfenced.FencedAt != nil {
		t.Fatal("a refused demotion fenced the home")
	}
	mustDo(t, 201, "PUT", h+"/generic/files/a0.txt", "a0", admin)

	// A home of replicas becomes a replica only through its demotion, which tells its peers and lists what they lack.
	toReplica := `{"format":"generic","kind":"local","local":{"replica":{"peer":"dr","repository":"mirror"}}}`
	if res := mustDo(t, 409, "PUT", h+"/api/v1/repositories/files", toReplica, admin); !strings.Contains(string(res.body), "demote") {
		t.Errorf("turning a home of replicas into a replica without demoting it: %s", res.body)
	}

	// Not fenced yet: no promotion without force.
	if res := mustDo(t, 409, "POST", r+"/api/v1/replication/replicas/mirror/promote", "{}", admin); !strings.Contains(string(res.body), "not fenced") {
		t.Errorf("promotion before the fence: %s", res.body)
	}
	mustDo(t, 201, "PUT", h+"/generic/files/b.txt", "b1", admin)

	var fenced struct {
		Epoch    int64
		FencedAt *string
	}
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", "", admin).json(t, &fenced)
	if fenced.Epoch != 2 || fenced.FencedAt == nil {
		t.Fatalf("fence = %+v", fenced)
	}
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", "", admin) // again: nothing changes
	if res := mustDo(t, 403, "PUT", h+"/generic/files/c.txt", "c1", admin); !strings.Contains(string(res.body), "fenced") {
		t.Errorf("a write to the fenced home: %s", res.body)
	}
	// Nor does its definition change, or the repository go: a delete and a create would make a writable home.
	def := `{"format":"generic","kind":"local","description":"changed","local":{"replication":{"enabled":false}}}`
	if res := mustDo(t, 409, "PUT", h+"/api/v1/repositories/files", def, admin); !strings.Contains(string(res.body), "fenced") {
		t.Errorf("an update of the fenced home: %s", res.body)
	}
	mustDo(t, 409, "DELETE", h+"/api/v1/repositories/files", "", admin)

	// The fence holds in the transaction too: a node whose cached definition is from before the fence lets a write
	// through its authorization, and the commit refuses it. The cache is filled before the row changes behind it.
	createRepo(t, h, `{"name":"stale","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	mustDo(t, 201, "PUT", h+"/generic/stale/x.txt", "x1", admin)
	if _, err := home.app.Pool.Exec(ctx, `UPDATE repositories SET replication_fenced_at = now() WHERE name = 'stale'`); err != nil {
		t.Fatal(err)
	}
	if res := do(t, "PUT", h+"/generic/stale/y.txt", strings.NewReader("y1"), admin); res.code != 409 || !strings.Contains(string(res.body), "fenced") {
		t.Errorf("a write committed to a fenced repository = %d %s, want 409", res.code, res.body)
	}
	mustDo(t, 404, "GET", h+"/generic/stale/y.txt", "", admin)

	st := waitReplica(t, r, "mirror", "the replica applies up to the fence", func(s replicaOpsStatus) bool { return s.Promotable })
	if st.HomeEpoch != 2 || st.HomeFencedSeq == nil || st.Cursor < *st.HomeFencedSeq {
		t.Fatalf("promotable replica = %+v", st)
	}
	waitBody(t, r+"/generic/mirror/b.txt", 200, "b1")

	var promoted struct {
		Epoch    int64
		OldHome  string
		Forced   bool
		Warnings []string
	}
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror/promote", "{}", admin).json(t, &promoted)
	if promoted.Epoch != 3 || promoted.OldHome != "home" || promoted.Forced || len(promoted.Warnings) != 0 {
		t.Fatalf("promotion = %+v", promoted)
	}
	mustDo(t, 404, "GET", r+"/api/v1/replication/replicas/mirror", "", admin)
	mustDo(t, 201, "PUT", r+"/generic/mirror/c.txt", "c1", admin)
	mustDo(t, 403, "PUT", h+"/generic/files/c.txt", "c1", admin)
	// The old home was told of the promotion before it committed: it cannot be unfenced, even with force, which
	// would make both sites writable.
	if res := mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true}`, admin); !strings.Contains(string(res.body), "two sites") {
		t.Errorf("unfencing the old home after a promotion: %s", res.body)
	}
	var old struct{ SupersededEpoch *int64 }
	if mustDo(t, 200, "GET", h+"/api/v1/replication/homes/files", "", admin).json(t, &old); old.SupersededEpoch == nil || *old.SupersededEpoch != 3 {
		t.Errorf("the old home's superseded epoch = %v, want 3", old.SupersededEpoch)
	}
	mustDo(t, 409, "POST", r+"/api/v1/replication/replicas/mirror/promote", "{}", admin) // not a replica any more
	var homes struct {
		Homes []struct {
			Repository string
			Epoch      int64
			Peers      []string
		}
	}
	mustDo(t, 200, "GET", r+"/api/v1/replication/homes", "", admin).json(t, &homes)
	if len(homes.Homes) != 1 || homes.Homes[0].Repository != "mirror" || homes.Homes[0].Epoch != 3 ||
		len(homes.Homes[0].Peers) != 1 || homes.Homes[0].Peers[0] != "home" {
		t.Errorf("homes at the new home = %+v", homes)
	}

	// The old home follows the new one. An epoch given for the new home that it does not report is refused,
	// changing nothing; one that it does is taken, and the demotion is audited as verified.
	pairBack(t, h, r)
	if res := mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/demote", `{"peer":"dr","repository":"mirror","force":true,"homeEpoch":9}`, admin); !strings.Contains(string(res.body), "epoch 3, not 9") {
		t.Errorf("a demotion with a wrong homeEpoch: %s", res.body)
	}
	mustDo(t, 200, "GET", h+"/api/v1/replication/homes/files", "", admin)
	var demoted struct {
		Unreplicated int64
		Warnings     []string
	}
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/demote", `{"peer":"dr","repository":"mirror","homeEpoch":3}`, admin).json(t, &demoted)
	if demoted.Unreplicated != 0 || len(demoted.Warnings) != 0 {
		t.Errorf("a planned switchover listed divergence: %+v", demoted)
	}
	var details string
	if err := home.app.Pool.QueryRow(ctx, `SELECT details::text FROM audit_log WHERE action = 'replication.demote'
		ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil || !strings.Contains(details, `"homeEpochVerified": true`) {
		t.Errorf("the demotion's audit entry = %s %v", details, err)
	}
	waitBody(t, h+"/generic/files/c.txt", 200, "c1")
	st = waitReplica(t, h, "files", "the old home follows the new one", func(s replicaOpsStatus) bool { return s.State == "live" })
	if st.HomeEpoch != 3 {
		t.Errorf("the old home's view of the new home's epoch = %d, want 3", st.HomeEpoch)
	}
	mustDo(t, 403, "PUT", h+"/generic/files/d.txt", "d1", admin)
	if res := mustDo(t, 409, "PUT", h+"/api/v1/repositories/files", `{"format":"generic","kind":"local","local":{}}`, admin); !strings.Contains(string(res.body), "promote") {
		t.Errorf("turning a replica into a home without promoting it: %s", res.body)
	}
}

// TestReplicationForcedPromotion promotes a replica whose home did not answer, with force: the old home, unfenced,
// takes more writes. When it is demoted to a replica of the promoted site, every write the new home never
// acknowledged is listed as divergence and parked: never overwritten or deleted. Each is then resolved: taking the
// home's version, keeping the replica's (until the home changes the path), discarding.
func TestReplicationForcedPromotion(t *testing.T) {
	home, replica := replicaSite(t), replicaSite(t)
	h, r := home.url, replica.url
	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"allowOverwrite":true,"replication":{"enabled":true,"peers":["dr"]}}}`)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "a1", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/k.txt", "k1", admin)
	pairSites(t, h, r, "")
	createRepo(t, r, `{"name":"files","format":"generic","kind":"local","local":{"replica":{"peer":"home"}}}`)
	waitBody(t, r+"/generic/files/k.txt", 200, "k1")
	waitReplica(t, r, "files", "live", func(s replicaOpsStatus) bool { return s.State == "live" })

	// The home goes quiet for the replica (paused here, as an unreachable home would be): its writes do not arrive.
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/files/pause", "", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "a2", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/x.txt", "x1", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/k.txt", "k2", admin)

	mustDo(t, 409, "POST", r+"/api/v1/replication/replicas/files/promote", `{}`, admin) // paused, and the home unfenced
	var promoted struct {
		Epoch    int64
		Forced   bool
		Warnings []string
	}
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/files/promote", `{"force":true}`, admin).json(t, &promoted)
	if !promoted.Forced || promoted.Epoch != 2 || len(promoted.Warnings) == 0 || !strings.Contains(promoted.Warnings[0], "demote") {
		t.Fatalf("forced promotion = %+v", promoted)
	}
	// Split brain while the old home is unfenced: it still takes writes. The new home takes its own.
	mustDo(t, 201, "PUT", h+"/generic/files/y.txt", "y1", admin)
	mustDo(t, 201, "PUT", r+"/generic/files/z.txt", "z1", admin)

	// Cut off, the old home was fenced and unfenced twice: its own epoch (3) went past the new home's (2), which
	// says nothing of which is the home.
	for range 2 {
		mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", "", admin)
		mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true}`, admin)
	}

	// The old home returns and is demoted: its writes after what the new home acknowledged are listed, path and
	// digest, and parked.
	pairBack(t, h, r)
	var demoted struct{ Unreplicated int64 }
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/demote", `{"peer":"dr"}`, admin).json(t, &demoted)
	if demoted.Unreplicated != 4 {
		t.Errorf("listed %d unreplicated writes, want 4 (a.txt, x.txt, k.txt, y.txt)", demoted.Unreplicated)
	}
	waitBody(t, h+"/generic/files/z.txt", 200, "z1")
	waitReplica(t, h, "files", "live", func(s replicaOpsStatus) bool {
		return s.State == "live" && s.OpenDivergence == 4 && s.HomeEpoch == 2
	})
	var newHome struct{ SupersededEpoch *int64 }
	if mustDo(t, 200, "GET", r+"/api/v1/replication/homes/files", "", admin).json(t, &newHome); newHome.SupersededEpoch != nil {
		t.Errorf("the new home was told it is superseded, at epoch %d", *newHome.SupersededEpoch)
	}
	// Parked: not overwritten with the new home's version, not deleted for being absent there.
	for path, body := range map[string]string{"a.txt": "a2", "x.txt": "x1", "k.txt": "k2", "y.txt": "y1"} {
		if res := mustDo(t, 200, "GET", h+"/generic/files/"+path, "", admin); string(res.body) != body {
			t.Errorf("%s at the old home = %q, want its own %q", path, res.body, body)
		}
	}
	entries := divergence(t, h, "repository=files")
	byPath := map[string]divergenceEntry{}
	for _, e := range entries {
		if e.Reason != "unreplicated" || e.LocalDigest == "" {
			t.Errorf("entry %+v", e)
		}
		byPath[e.Path] = e
	}
	if len(byPath) != 4 || byPath["a.txt"].HomeDigest == "" || byPath["x.txt"].HomeDigest != "" {
		t.Fatalf("divergence = %+v", entries)
	}
	mustDo(t, 400, "POST", fmt.Sprintf("%s/api/v1/replication/divergence/%d/resolve", h, byPath["a.txt"].ID), `{"resolution":"merge"}`, admin)

	// Keeping the replica's version is measured against what the home holds there: refused while the replica has
	// not compared the path with its home yet (as right after the demotion, before its first pull). Shown on an entry
	// made by hand, for a path no pull compares: the puller compares every parked path again now and then (the first
	// time right after it caught up, which may still be under way here) and records what the home holds, so an entry
	// of a.txt, x.txt, k.txt or y.txt may be compared again between any two requests. unseen.txt is stored at neither
	// site, and a hold placed at the replica (its own entry) keeps the puller from comparing the path at all.
	ctx := context.Background()
	var unseen int64
	if err := home.app.Pool.QueryRow(ctx, `WITH r AS (SELECT id FROM repositories WHERE name = 'files'),
			hold AS (INSERT INTO replication_divergence (repository_id, path, reason) SELECT id, 'unseen.txt', 'local_hold' FROM r)
		INSERT INTO replication_divergence (repository_id, path, reason, local_digest)
		SELECT id, 'unseen.txt', 'unreplicated', $1 FROM r RETURNING id`, byPath["x.txt"].LocalDigest).Scan(&unseen); err != nil {
		t.Fatal(err)
	}
	if res := mustDo(t, 409, "POST", fmt.Sprintf("%s/api/v1/replication/divergence/%d/resolve", h, unseen),
		`{"resolution":"replica"}`, admin); !strings.Contains(string(res.body), "compared") {
		t.Errorf("keeping a version before the home was compared: %s", res.body)
	}
	if _, err := home.app.Pool.Exec(ctx, `DELETE FROM replication_divergence WHERE path = 'unseen.txt'`); err != nil {
		t.Fatal(err)
	}

	// Take the home's version of a.txt; keep the replica's x.txt and k.txt; discard y.txt's entry.
	resolve := func(path, how string) {
		mustDo(t, 200, "POST", fmt.Sprintf("%s/api/v1/replication/divergence/%d/resolve", h, byPath[path].ID),
			`{"resolution":"`+how+`"}`, admin)
	}
	resolve("a.txt", "home")
	resolve("x.txt", "replica")
	resolve("k.txt", "replica")
	resolve("y.txt", "discard")
	mustDo(t, 409, "POST", fmt.Sprintf("%s/api/v1/replication/divergence/%d/resolve", h, byPath["y.txt"].ID), `{"resolution":"home"}`, admin)
	waitBody(t, h+"/generic/files/a.txt", 200, "a1")
	waitReplica(t, h, "files", "resolved", func(s replicaOpsStatus) bool { return s.OpenDivergence == 0 && s.KeptPaths == 2 })
	if res := mustDo(t, 200, "GET", h+"/generic/files/x.txt", "", admin); string(res.body) != "x1" {
		t.Errorf("kept x.txt = %q", res.body)
	}
	if kept := divergence(t, h, "status=kept"); len(kept) != 2 {
		t.Errorf("kept entries = %+v", kept)
	}
	// The gauge is what the puller counted at its last pull, which may come after the status, read from the database.
	waitFor(t, func() bool {
		m := mustDo(t, 200, "GET", h+"/metrics", "", admin).body
		return strings.Contains(string(m), `stashyard_replication_kept_paths{peer="dr",repository="files"} 2`)
	})

	// A kept path follows its home again once the home changes it.
	mustDo(t, 201, "PUT", r+"/generic/files/k.txt", "k3", admin)
	waitBody(t, h+"/generic/files/k.txt", 200, "k3")
	waitReplica(t, h, "files", "one kept path left", func(s replicaOpsStatus) bool { return s.KeptPaths == 1 })
	if res := mustDo(t, 200, "GET", h+"/generic/files/x.txt", "", admin); string(res.body) != "x1" {
		t.Errorf("kept x.txt = %q", res.body)
	}
}

// TestReplicationEpochFence: a home whose repository's epoch is below what its replica has seen (an old home that
// came back after another site was promoted) is refused on both sides: it answers 409 epoch_superseded, and the
// replica stops as diverged and applies nothing from it.
func TestReplicationEpochFence(t *testing.T) {
	home, replica := replicaSite(t), replicaSite(t)
	h, r := home.url, replica.url
	ctx := context.Background()
	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	pairSites(t, h, r, "")
	createRepo(t, r, `{"name":"files","format":"generic","kind":"local","local":{"replica":{"peer":"home"}}}`)
	mustDo(t, 400, "POST", h+"/api/v1/replication/homes/files/unfence", `{}`, admin) // needs force
	mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true}`, admin)
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", "", admin)
	waitReplica(t, r, "files", "the fence seen", func(s replicaOpsStatus) bool { return s.HomeEpoch == 2 && s.HomeFencedSeq != nil })

	// The home goes back to an earlier epoch (a restore of an old home) and takes a write.
	if _, err := home.app.Pool.Exec(ctx, `UPDATE repositories SET replication_epoch = 1 WHERE name = 'files'`); err != nil {
		t.Fatal(err)
	}
	if _, err := home.app.Pool.Exec(ctx, `UPDATE repositories SET replication_fenced_at = NULL WHERE name = 'files'`); err != nil {
		t.Fatal(err)
	}
	home.app.Repos.Forget()
	mustDo(t, 201, "PUT", h+"/generic/files/late.txt", "late", admin)
	st := waitReplica(t, r, "files", "diverged", func(s replicaOpsStatus) bool { return s.State == "diverged" })
	if !strings.Contains(st.LastError, "epoch") {
		t.Errorf("diverged without naming the epoch: %+v", st)
	}
	mustDo(t, 404, "GET", r+"/generic/files/late.txt", "", admin)
	// A higher epoch a peer presents is not recorded: only the peer a fenced home was fenced for, telling of its
	// promotion, makes it record that it was superseded (TestReplicationTellsOnlyFromFencedPeer).
	var superseded *int64
	if err := home.app.Pool.QueryRow(ctx, `SELECT replication_superseded_epoch FROM repositories WHERE name = 'files'`).
		Scan(&superseded); err != nil || superseded != nil {
		t.Fatalf("the home recorded a superseding epoch from a plain request: %v %v", superseded, err)
	}
}

// TestReplicationDemoteListsNeverHeld: a demoted home lists, beside its writes after what the new home acknowledged,
// the artifacts the new home never held as it had them while it was a replica: paths outside the patterns it
// replicated with, and paths whose changes it had parked (here behind a hold placed at the replica). None is
// overwritten or deleted when the old home converges to its new home.
func TestReplicationDemoteListsNeverHeld(t *testing.T) {
	home, replica := replicaSite(t), replicaSite(t)
	h, r := home.url, replica.url
	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"allowOverwrite":true,"replication":{"enabled":true,"peers":["dr"]}}}`)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "a1", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/held.txt", "h1", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/skip/s.txt", "s1", admin)
	pairSites(t, h, r, "")
	createRepo(t, r, `{"name":"files","format":"generic","kind":"local","local":{"replica":{"peer":"home","exclude":["skip/**"]}}}`)
	waitBody(t, r+"/generic/files/held.txt", 200, "h1")
	mustDo(t, 404, "GET", r+"/generic/files/skip/s.txt", "", admin)
	mustDo(t, 200, "PUT", r+"/api/v1/repositories/files/legal-hold?path=held.txt", "", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/held.txt", "h2", admin)
	waitReplica(t, r, "files", "the change behind the hold is parked", func(s replicaOpsStatus) bool { return s.OpenDivergence >= 2 })
	// An administrator kept the replica's version of k.txt over the home's: resolved, not open, yet the home's
	// version there was never held at the replica either.
	// (Made here by hand: the home holds k1 there, the digest the entry names, so the path stays kept.)
	mustDo(t, 201, "PUT", h+"/generic/files/k.txt", "k1", admin)
	waitBody(t, r+"/generic/files/k.txt", 200, "k1")
	sum := sha256.Sum256([]byte("k1"))
	if _, err := replica.app.Pool.Exec(context.Background(), `INSERT INTO replication_divergence
			(repository_id, path, reason, home_digest, local_digest, resolution, resolved_at, resolved_by)
		SELECT id, 'k.txt', 'digest_mismatch', $1, 'sha256:01', 'replica', now(), 'admin'
		FROM repositories WHERE name = 'files'`, "sha256:"+hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}

	// A planned switchover: nothing after the fence is missing, yet three paths never reached the new home as here.
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", "", admin)
	waitReplica(t, r, "files", "promotable", func(s replicaOpsStatus) bool { return s.Promotable })
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/files/promote", "{}", admin)
	mustDo(t, 201, "PUT", r+"/generic/files/a.txt", "a2", admin) // the new home's own write converges as usual
	pairBack(t, h, r)
	var demoted struct{ Unreplicated int64 }
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/demote", `{"peer":"dr"}`, admin).json(t, &demoted)
	if demoted.Unreplicated != 3 {
		t.Errorf("listed %d paths, want 3 (held.txt, k.txt, skip/s.txt)", demoted.Unreplicated)
	}
	waitBody(t, h+"/generic/files/a.txt", 200, "a2")
	waitReplica(t, h, "files", "live", func(s replicaOpsStatus) bool { return s.State == "live" })
	// A change after the backfill arrives once the snapshot is applied, the listed paths included.
	mustDo(t, 201, "PUT", r+"/generic/files/last.txt", "l1", admin)
	waitBody(t, h+"/generic/files/last.txt", 200, "l1")
	for path, body := range map[string]string{"held.txt": "h2", "skip/s.txt": "s1"} {
		if res := mustDo(t, 200, "GET", h+"/generic/files/"+path, "", admin); string(res.body) != body {
			t.Errorf("%s at the old home = %q, want its own %q", path, res.body, body)
		}
	}
	for _, e := range divergence(t, h, "repository=files") {
		if e.Reason != "unreplicated" || (e.Path != "held.txt" && e.Path != "skip/s.txt" && e.Path != "k.txt") {
			t.Errorf("unexpected divergence %+v", e)
		}
	}
	var neverHeld string
	if err := home.app.Pool.QueryRow(context.Background(), `SELECT d.details->>'neverHeld' FROM replication_divergence d
		JOIN repositories r ON r.id = d.repository_id WHERE r.name = 'files' AND d.path = 'k.txt'`).Scan(&neverHeld); err != nil || neverHeld != "kept" {
		t.Errorf("k.txt listed as never held = %q %v", neverHeld, err)
	}
}

// TestReplicationResolveKeepsLocalHolds: taking the home's version for a change a hold placed at the replica parked
// does not release the hold behind the administrator's back; only resolving the hold's own entry does, and that is
// audited as a release.
func TestReplicationResolveKeepsLocalHolds(t *testing.T) {
	home, replica := replicaSite(t), replicaSite(t)
	h, r := home.url, replica.url
	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"allowOverwrite":true,"replication":{"enabled":true,"peers":["dr"]}}}`)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "a1", admin)
	pairSites(t, h, r, "")
	createRepo(t, r, `{"name":"files","format":"generic","kind":"local","local":{"replica":{"peer":"home"}}}`)
	waitBody(t, r+"/generic/files/a.txt", 200, "a1")
	mustDo(t, 200, "PUT", r+"/api/v1/repositories/files/legal-hold?path=a.txt", "", admin)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "a2", admin)
	var held, hold divergenceEntry
	waitUntil(t, "the change behind the hold parked", func() (bool, string) {
		for _, e := range divergence(t, r, "repository=files") {
			switch e.Reason {
			case "held":
				held = e
			case "local_hold":
				hold = e
			}
		}
		return held.ID != 0 && hold.ID != 0, fmt.Sprintf("%+v %+v", held, hold)
	})
	if res := mustDo(t, 409, "POST", fmt.Sprintf("%s/api/v1/replication/divergence/%d/resolve", r, held.ID),
		`{"resolution":"home"}`, admin); !strings.Contains(string(res.body), "hold") {
		t.Errorf("taking the home's version past a hold: %s", res.body)
	}
	if b := mustDo(t, 200, "GET", r+"/generic/files/a.txt", "", admin).body; string(b) != "a1" {
		t.Errorf("the held artifact changed: %q", b)
	}
	mustDo(t, 200, "POST", fmt.Sprintf("%s/api/v1/replication/divergence/%d/resolve", r, hold.ID), `{"resolution":"home"}`, admin)
	waitBody(t, r+"/generic/files/a.txt", 200, "a2")
	var log struct {
		Entries []struct{ Action, Target string }
	}
	mustDo(t, 200, "GET", r+"/api/v1/audit?action=artifact.release", "", admin).json(t, &log)
	if len(log.Entries) != 1 || log.Entries[0].Target != "files/a.txt" {
		t.Errorf("the release is not audited: %+v", log)
	}
}

// homeOpsStatus is the part of a home's status the tests read.
type homeOpsStatus struct {
	Epoch           int64
	FencedAt        *string
	FencedFor       string
	SupersededEpoch *int64
	Pending         *struct {
		Peer  string
		Epoch int64
	}
	Tell *struct {
		Peer      string
		Epoch     int64
		Confirmed bool
		Attempts  int
		Error     string
		Resolved  string
	}
	Warning string
}

func homeStatus(t *testing.T, base, name string) homeOpsStatus {
	t.Helper()
	var h homeOpsStatus
	mustDo(t, 200, "GET", base+"/api/v1/replication/homes/"+name, "", admin).json(t, &h)
	return h
}

// switchoverSites makes a home (files, granting dr) and a replica of it (mirror), fences the home and waits until
// the replica has applied up to the fence.
func switchoverSites(t *testing.T) (home, replica *node) {
	t.Helper()
	home, replica = replicaSite(t), replicaSite(t)
	h, r := home.url, replica.url
	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	mustDo(t, 201, "PUT", h+"/generic/files/a.txt", "a1", admin)
	pairSites(t, h, r, "")
	createRepo(t, r, `{"name":"mirror","format":"generic","kind":"local","local":{"replica":{"peer":"home","repository":"files"}}}`)
	waitBody(t, r+"/generic/mirror/a.txt", 200, "a1")
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", "", admin)
	waitReplica(t, r, "mirror", "the replica applies up to the fence", func(s replicaOpsStatus) bool { return s.Promotable })
	return home, replica
}

// TestReplicationPromotionFailsAfterTell: a promotion that fails after its old home was told it is pending answers
// 409 saying so, and cancels it there: the old home can be unfenced again. A promotion whose confirmation does not
// reach the old home is shown as unconfirmed, keeps the old home fenced (pending), and is confirmed by a retry.
func TestReplicationPromotionFailsAfterTell(t *testing.T) {
	home, replica := switchoverSites(t)
	h, r := home.url, replica.url
	ctx := context.Background()

	// The promotion's transaction fails after the home was told.
	if _, err := replica.app.Pool.Exec(ctx, `CREATE FUNCTION fail_promotion() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF OLD.replication_home IS NOT NULL AND NEW.replication_home IS NULL THEN
				RAISE EXCEPTION 'injected failure';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER fail_promotion BEFORE UPDATE ON repositories FOR EACH ROW EXECUTE FUNCTION fail_promotion()`); err != nil {
		t.Fatal(err)
	}
	res := mustDo(t, 409, "POST", r+"/api/v1/replication/replicas/mirror/promote", "{}", admin)
	if !strings.Contains(string(res.body), "told it is cancelled") {
		t.Errorf("a promotion that failed after the tell: %s", res.body)
	}
	mustDo(t, 200, "GET", r+"/api/v1/replication/replicas/mirror", "", admin) // still a replica
	if st := homeStatus(t, h, "files"); st.Pending != nil || st.SupersededEpoch != nil || st.FencedAt == nil {
		t.Fatalf("the old home after a failed promotion = %+v", st)
	}
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true}`, admin)
	mustDo(t, 201, "PUT", h+"/generic/files/b.txt", "b1", admin)
	if _, err := replica.app.Pool.Exec(ctx, `DROP TRIGGER fail_promotion ON repositories`); err != nil {
		t.Fatal(err)
	}

	// Fenced again; this time the old home cannot record the confirmation (its update fails).
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", "", admin)
	waitReplica(t, r, "mirror", "the replica applies up to the new fence", func(s replicaOpsStatus) bool { return s.Promotable && s.HomeEpoch == 3 })
	if _, err := home.app.Pool.Exec(ctx, `CREATE FUNCTION fail_confirm() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.replication_superseded_epoch IS DISTINCT FROM OLD.replication_superseded_epoch THEN
				RAISE EXCEPTION 'injected failure';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER fail_confirm BEFORE UPDATE ON repositories FOR EACH ROW EXECUTE FUNCTION fail_confirm()`); err != nil {
		t.Fatal(err)
	}
	var promoted struct {
		Epoch    int64
		Warnings []string
	}
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror/promote", "{}", admin).json(t, &promoted)
	if promoted.Epoch != 4 || len(promoted.Warnings) != 1 || !strings.Contains(promoted.Warnings[0], "could not be told") {
		t.Errorf("a promotion whose confirmation failed = %+v", promoted)
	}
	if st := homeStatus(t, r, "mirror"); st.Tell == nil || st.Tell.Confirmed || st.Tell.Attempts < 3 || st.Tell.Peer != "home" ||
		!strings.Contains(st.Warning, "not confirmed") {
		t.Errorf("the new home before the confirmation = %+v", st)
	}
	st := homeStatus(t, h, "files")
	if st.Pending == nil || st.Pending.Epoch != 4 || st.Pending.Peer != "dr" || !strings.Contains(st.Warning, "cancelPending 4") {
		t.Fatalf("the old home with the promotion pending = %+v", st)
	}
	if res := mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true}`, admin); !strings.Contains(string(res.body), "cancelPending 4") {
		t.Errorf("unfencing with a promotion pending: %s", res.body)
	}
	if _, err := home.app.Pool.Exec(ctx, `DROP TRIGGER fail_confirm ON repositories`); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the promotion confirmed by a retry", func() (bool, string) {
		st := homeStatus(t, h, "files")
		return st.SupersededEpoch != nil && *st.SupersededEpoch == 4 && st.Pending == nil, fmt.Sprintf("%+v", st)
	})
	waitUntil(t, "the new home sees the confirmation", func() (bool, string) {
		st := homeStatus(t, r, "mirror")
		return st.Tell == nil, fmt.Sprintf("%+v", st)
	})
	if res := mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true}`, admin); !strings.Contains(string(res.body), "two sites") {
		t.Errorf("unfencing after the confirmation: %s", res.body)
	}
}

// TestReplicationLostConfirmationResolvedByDemotion: a promotion whose confirmation never reaches the old home is
// retried until the old home is demoted to a replica of the new one; then the new home sees it follow, stops
// retrying, and shows the confirmation as resolved, with no warning. A confirmation the old home refused (it was not
// retried) is resolved the same way once the old home follows.
func TestReplicationLostConfirmationResolvedByDemotion(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(map[bool]string{false: "unconfirmed", true: "refused"}[refused], func(t *testing.T) {
			lostConfirmation(t, refused)
		})
	}
}

func lostConfirmation(t *testing.T, refused bool) {
	home, replica := switchoverSites(t)
	h, r := home.url, replica.url
	ctx := context.Background()
	if _, err := home.app.Pool.Exec(ctx, `CREATE FUNCTION fail_confirm() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.replication_superseded_epoch IS DISTINCT FROM OLD.replication_superseded_epoch THEN
				RAISE EXCEPTION 'injected failure';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER fail_confirm BEFORE UPDATE ON repositories FOR EACH ROW EXECUTE FUNCTION fail_confirm()`); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 200, "POST", r+"/api/v1/replication/replicas/mirror/promote", "{}", admin)
	waitUntil(t, "the confirmation retried", func() (bool, string) {
		st := homeStatus(t, r, "mirror")
		return st.Tell != nil && !st.Tell.Confirmed && st.Tell.Attempts >= 4, fmt.Sprintf("%+v", st)
	})
	if refused {
		if _, err := replica.app.Pool.Exec(ctx, `UPDATE repositories SET replication_promoted =
			jsonb_set(replication_promoted, '{tell,refused}', 'true') WHERE name = 'mirror'`); err != nil {
			t.Fatal(err)
		}
	}

	// The old home is demoted without the confirmation (it never recorded it), and follows the new home.
	pairBack(t, h, r)
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/demote", `{"peer":"dr","repository":"mirror"}`, admin)
	waitReplica(t, h, "files", "the old home follows the new one", func(s replicaOpsStatus) bool { return s.State == "live" })
	var st homeOpsStatus
	waitUntil(t, "the lost confirmation resolved", func() (bool, string) {
		st = homeStatus(t, r, "mirror")
		return st.Tell != nil && st.Tell.Confirmed && st.Tell.Resolved != "", fmt.Sprintf("%+v", st)
	})
	if st.Warning != "" || !strings.Contains(st.Tell.Resolved, "follows this site") {
		t.Errorf("the new home with the confirmation resolved = %+v", st)
	}
	// No more retries: the attempts stay as they were.
	attempts := st.Tell.Attempts
	time.Sleep(time.Second)
	if st = homeStatus(t, r, "mirror"); st.Tell == nil || st.Tell.Attempts != attempts {
		t.Errorf("the confirmation is still retried after it was resolved: %+v", st)
	}
	if !refused {
		var details string
		if err := replica.app.Pool.QueryRow(ctx, `SELECT details::text FROM audit_log
			WHERE action = 'replication.promotion.confirm' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil ||
			!strings.Contains(details, `"resolved"`) {
			t.Errorf("the resolution's audit entry = %s %v", details, err)
		}
	}
}

// TestReplicationCancelPendingPromotion: a promotion a peer told the home of and never confirmed or cancelled (the
// promoting site was lost) keeps the home fenced, until an administrator cancels it there by its epoch, once it is
// old enough; that is audited. The peer's confirmation is refused afterwards.
func TestReplicationCancelPendingPromotion(t *testing.T) {
	home, _ := switchoverSites(t)
	h := home.url
	ctx := context.Background()
	key := bearerOf(replicationKey(t, h, "dr")) // the promoting site's key; it is then lost
	feed := h + "/api/replication/v1/repositories/files/feed?promotion="
	if res := mustDo(t, 409, "GET", feed+"pending&epoch=3", "", key); !strings.Contains(string(res.body), "promotion_pending") {
		t.Fatalf("the tell: %s", res.body)
	}
	if st := homeStatus(t, h, "files"); st.Pending == nil || st.Pending.Epoch != 3 || st.SupersededEpoch != nil {
		t.Fatalf("the home with a promotion pending = %+v", st)
	}
	mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true}`, admin)
	mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true,"cancelPending":2}`, admin)
	if res := mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true,"cancelPending":3}`, admin); !strings.Contains(string(res.body), "may still be under way") {
		t.Errorf("cancelling a fresh pending promotion: %s", res.body)
	}
	if _, err := home.app.Pool.Exec(ctx, `UPDATE repositories SET replication_pending_at = now() - interval '6 minutes'
		WHERE name = 'files'`); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true,"cancelPending":2}`, admin)
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/unfence", `{"force":true,"cancelPending":3}`, admin)
	var details string
	if err := home.app.Pool.QueryRow(ctx, `SELECT details::text FROM audit_log WHERE action = 'replication.unfence'
		ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil || !strings.Contains(details, `"cancelledPromotion"`) {
		t.Errorf("the unfence's audit entry = %s %v", details, err)
	}
	// The lost site comes back: its cancel finds nothing to cancel, and its confirmation is refused, recording nothing.
	if res := mustDo(t, 409, "GET", feed+"cancel&epoch=3", "", key); !strings.Contains(string(res.body), "promotion_cancelled") ||
		!strings.Contains(string(res.body), "nothing to cancel") {
		t.Errorf("a cancel after the administrator's: %s", res.body)
	}
	if res := mustDo(t, 409, "GET", feed+"confirm&epoch=3", "", key); !strings.Contains(string(res.body), "promotion_refused") {
		t.Errorf("a confirmation after the cancel: %s", res.body)
	}
	if st := homeStatus(t, h, "files"); st.SupersededEpoch != nil || st.Pending != nil || st.FencedAt != nil {
		t.Errorf("the home after a refused confirmation = %+v", st)
	}
	mustDo(t, 201, "PUT", h+"/generic/files/b.txt", "b1", admin)
	// Not fenced: a promotion cannot be told to it.
	if res := mustDo(t, 409, "GET", feed+"pending&epoch=4", "", key); !strings.Contains(string(res.body), "not fenced") {
		t.Errorf("a tell to an unfenced home: %s", res.body)
	}
	mustDo(t, 400, "GET", feed+"later&epoch=4", "", key)
}

// TestReplicationTellsOnlyFromFencedPeer: a home takes tells about a promotion only from the peer it was fenced for,
// and only while fenced; another peer granted the repository (a read-only third site) can neither make a promotion
// pending nor mark the home superseded, and each refusal is audited. A repository granting several peers is fenced
// for one named.
func TestReplicationTellsOnlyFromFencedPeer(t *testing.T) {
	home := replicaSite(t)
	h := home.url
	ctx := context.Background()
	createRepo(t, h, `{"name":"files","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr","third"]}}}`)
	dr, third := bearerOf(replicationKey(t, h, "dr")), bearerOf(replicationKey(t, h, "third"))
	feed := h + "/api/replication/v1/repositories/files/feed?promotion="

	// Unfenced: nobody's tell is taken, and a plain higher epoch records nothing.
	mustDo(t, 409, "GET", feed+"pending&epoch=5", "", third)
	if res := mustDo(t, 409, "GET", h+"/api/replication/v1/repositories/files/feed?epoch=5", "", third); !strings.Contains(string(res.body), "epoch_superseded") {
		t.Errorf("a plain request at a higher epoch: %s", res.body)
	}
	if res := mustDo(t, 400, "POST", h+"/api/v1/replication/homes/files/fence", "", admin); !strings.Contains(string(res.body), "name the one") {
		t.Errorf("fencing a repository granting two peers without naming one: %s", res.body)
	}
	mustDo(t, 400, "POST", h+"/api/v1/replication/homes/files/fence", `{"peer":"other"}`, admin)
	var st homeOpsStatus
	mustDo(t, 200, "POST", h+"/api/v1/replication/homes/files/fence", `{"peer":"dr"}`, admin)
	if st = homeStatus(t, h, "files"); st.FencedAt == nil || st.FencedFor != "dr" || st.SupersededEpoch != nil {
		t.Fatalf("fenced for dr = %+v", st)
	}

	for _, op := range []string{"pending", "confirm"} {
		if res := mustDo(t, 409, "GET", feed+op+"&epoch=3", "", third); !strings.Contains(string(res.body), "promotion_refused") {
			t.Errorf("third's %s: %s", op, res.body)
		}
	}
	mustDo(t, 409, "GET", h+"/api/replication/v1/repositories/files/feed?epoch=9", "", third)
	if st = homeStatus(t, h, "files"); st.Pending != nil || st.SupersededEpoch != nil {
		t.Fatalf("the home after third's tells = %+v", st)
	}
	var refusals int
	if err := home.app.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE actor = 'peer:third'
		AND action IN ('replication.promotion.pending', 'replication.epoch.superseded') AND NOT success`).
		Scan(&refusals); err != nil || refusals != 3 { // the tell before the fence too
		t.Errorf("audited refusals = %d %v", refusals, err)
	}
	// While dr's promotion is pending, the fence cannot be moved to another peer.
	mustDo(t, 409, "GET", feed+"pending&epoch=3", "", dr)
	mustDo(t, 409, "POST", h+"/api/v1/replication/homes/files/fence", `{"peer":"third"}`, admin)
	// Nor can another peer cancel it: refused (not answered as cancelled), audited, and it stays pending.
	if res := mustDo(t, 409, "GET", feed+"cancel&epoch=3", "", third); !strings.Contains(string(res.body), "promotion_refused") ||
		!strings.Contains(string(res.body), "peer dr's") {
		t.Errorf("third's cancel of dr's pending promotion: %s", res.body)
	}
	if st = homeStatus(t, h, "files"); st.Pending == nil || st.Pending.Peer != "dr" || st.Pending.Epoch != 3 {
		t.Fatalf("dr's promotion after third's cancel = %+v", st)
	}
	if err := home.app.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE actor = 'peer:third'
		AND action = 'replication.promotion.cancel' AND NOT success`).Scan(&refusals); err != nil || refusals != 1 {
		t.Errorf("audited cancel refusals = %d %v", refusals, err)
	}
	mustDo(t, 409, "GET", feed+"confirm&epoch=3", "", third)
	mustDo(t, 409, "GET", feed+"confirm&epoch=3", "", dr)
	if st = homeStatus(t, h, "files"); st.SupersededEpoch == nil || *st.SupersededEpoch != 3 || st.Pending != nil {
		t.Errorf("the home after dr's confirmation = %+v", st)
	}
}

// TestReplicationDemoteChecksCursorFirst: a demotion the new home's cursor cannot support (it never followed the
// repository from here) is refused before the home is fenced: it changes nothing.
func TestReplicationDemoteChecksCursorFirst(t *testing.T) {
	a, b := replicaSite(t), replicaSite(t)
	createRepo(t, a.url, `{"name":"files","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	createRepo(t, b.url, `{"name":"files","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	pairSites(t, b.url, a.url, "") // a pulls from b (its peer "home"), which never followed a's repository
	if res := mustDo(t, 409, "POST", a.url+"/api/v1/replication/homes/files/demote", `{"peer":"home"}`, admin); !strings.Contains(string(res.body), "never followed") {
		t.Errorf("a demotion to a peer without a cursor: %s", res.body)
	}
	if st := homeStatus(t, a.url, "files"); st.FencedAt != nil || st.Epoch != 1 {
		t.Errorf("a refused demotion fenced the home: %+v", st)
	}
	mustDo(t, 201, "PUT", a.url+"/generic/files/x.txt", "x", admin)
}

// TestReplicationForcedDemoteEpoch: a forced demotion that cannot ask the new home for its epoch takes the epoch
// given (homeEpoch), else the one the new home confirmed here, and is refused (before fencing) with neither: the
// demoted home's own epoch says nothing of the new home's.
func TestReplicationForcedDemoteEpoch(t *testing.T) {
	h, other := replicaSite(t), replicaSite(t)
	ctx := context.Background()
	for _, name := range []string{"files", "told"} {
		createRepo(t, h.url, `{"name":"`+name+`","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	}
	replicationKey(t, h.url, "dr")
	in, _ := json.Marshal(map[string]string{"url": "http://127.0.0.1:1", "key": replicationKey(t, other.url, "home")})
	mustDo(t, 200, "PUT", h.url+"/api/v1/replication/peers/dr", string(in), admin) // the new home, unreachable

	if res := mustDo(t, 409, "POST", h.url+"/api/v1/replication/homes/files/demote", `{"peer":"dr","force":true}`, admin); !strings.Contains(string(res.body), "homeEpoch") {
		t.Errorf("a forced demotion without the new home's epoch: %s", res.body)
	}
	if st := homeStatus(t, h.url, "files"); st.FencedAt != nil {
		t.Errorf("a refused demotion fenced the home: %+v", st)
	}
	mustDo(t, 400, "POST", h.url+"/api/v1/replication/homes/files/demote", `{"peer":"dr","force":true,"homeEpoch":-1}`, admin)
	var demoted struct{ Warnings []string }
	mustDo(t, 200, "POST", h.url+"/api/v1/replication/homes/files/demote", `{"peer":"dr","force":true,"homeEpoch":7}`, admin).json(t, &demoted)
	if len(demoted.Warnings) < 2 || !strings.Contains(demoted.Warnings[1], "could not be checked") {
		t.Errorf("a demotion with an unverified homeEpoch: %+v", demoted)
	}
	var st replicaOpsStatus
	if mustDo(t, 200, "GET", h.url+"/api/v1/replication/replicas/files", "", admin).json(t, &st); st.HomeEpoch != 7 {
		t.Errorf("the replica's view of the new home's epoch = %d, want 7 (as given)", st.HomeEpoch)
	}
	var details string
	if err := h.app.Pool.QueryRow(ctx, `SELECT details::text FROM audit_log WHERE action = 'replication.demote'
		AND target = 'files' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil ||
		!strings.Contains(details, `"homeEpoch": 7`) || !strings.Contains(details, `"homeEpochVerified": false`) {
		t.Errorf("the forced demotion's audit entry = %s %v", details, err)
	}

	// The new home confirmed its promotion at epoch 5 before it became unreachable.
	if _, err := h.app.Pool.Exec(ctx, `UPDATE repositories SET replication_superseded_epoch = 5 WHERE name = 'told'`); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 200, "POST", h.url+"/api/v1/replication/homes/told/demote", `{"peer":"dr","force":true}`, admin)
	if mustDo(t, 200, "GET", h.url+"/api/v1/replication/replicas/told", "", admin).json(t, &st); st.HomeEpoch != 5 {
		t.Errorf("the replica's view of the new home's epoch = %d, want 5 (as confirmed)", st.HomeEpoch)
	}
}
