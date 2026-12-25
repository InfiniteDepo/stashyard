// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// replicationKey creates the peer and a key of it through the admin API, returning the key's secret.
func replicationKey(t *testing.T, base, peer string) string {
	t.Helper()
	if r := do(t, "GET", base+"/api/v1/replication/peers/"+peer, nil, admin); r.code == 404 {
		mustDo(t, 201, "POST", base+"/api/v1/replication/peers", `{"name":"`+peer+`","description":"a test site"}`, admin)
	}
	var k struct {
		Secret string
		Hint   string
	}
	mustDo(t, 201, "POST", base+"/api/v1/replication/peers/"+peer+"/keys", `{"name":"test","expiresIn":"90d"}`, admin).json(t, &k)
	if !strings.HasPrefix(k.Secret, "syr_") || strings.Contains(k.Hint, k.Secret[4:]) {
		t.Fatalf("key = %+v", k)
	}
	return k.Secret
}

// follow starts the peer's cursor in a repository's feed with a snapshot, and returns the snapshot's head: the
// cursor to follow the feed from.
func follow(t *testing.T, base, key, repo string) int64 {
	t.Helper()
	var snap struct{ Head int64 }
	mustDo(t, 200, "GET", base+"/api/replication/v1/repositories/"+repo+"/snapshot", "", bearerOf(key)).json(t, &snap)
	return snap.Head
}

// waitFeed follows a repository's feed from after until an event of the type at the path turns up, returning its
// seq and the cursor to follow on from. A peer's cursor never goes backwards: the next call goes on from there.
func waitFeed(t *testing.T, base, key, repo string, after int64, typ, path string) (int64, int64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var p struct {
			Next   int64
			Events []struct {
				Seq        int64
				Type, Path string
			}
		}
		mustDo(t, 200, "GET", fmt.Sprintf("%s/api/replication/v1/repositories/%s/feed?after=%d", base, repo, after), "",
			bearerOf(key)).json(t, &p)
		after = p.Next
		for _, ev := range p.Events {
			if ev.Type == typ && ev.Path == path {
				return ev.Seq, after
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s %s/%s in the feed", typ, repo, path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestReplicationAuthMatrix is the replication key's side of the authorization matrix: the key serves every
// replication route for the repositories that grant its peer, and nothing else; it is no credential anywhere else.
func TestReplicationAuthMatrix(t *testing.T) {
	nd := clusterWith(t, 1, mcpOn)[0] // with every route of the matrix served
	a := nd.url
	createRepo(t, a, `{"name":"priv","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["dr"]}}}`)
	createRepo(t, a, `{"name":"other","format":"generic","kind":"local","local":{"replication":{"enabled":true,"peers":["elsewhere"]}}}`)
	mustDo(t, 201, "PUT", a+"/generic/priv/f.txt", "content", admin)
	mustDo(t, 201, "PUT", a+"/generic/other/f.txt", "content", admin)
	// The matrix's builds exist, so the build routes reach their credential check.
	for _, n := range []string{"1", "2", "3"} {
		mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"app","number":"`+n+`","close":`+strconv.FormatBool(n != "2")+
			`,"artifacts":[{"repository":"priv","path":"f.txt"}]}`, admin)
	}
	var art struct{ Digest string }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/priv/artifact?path=f.txt", "", admin).json(t, &art)
	key := replicationKey(t, a, "dr")
	head := follow(t, a, key, "priv")
	var privRef struct{ Repository struct{ UID string } }
	mustDo(t, 200, "GET", a+"/api/replication/v1/repositories/priv", "", bearerOf(key)).json(t, &privRef)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"plain","password":"`+userPW+`","admin":true}`, admin)
	adminKey := newKey(t, a, "plain")

	others := map[string]map[string]string{
		"anonymous":            nil,
		"bootstrap token":      admin,
		"admin API key":        bearerOf(adminKey),
		"admin password":       {"Authorization": "Basic " + basic("plain", userPW)},
		"key as basic":         {"Authorization": "Basic " + basic("dr", key)},
		"key without a scheme": {"Authorization": key},
	}
	n := 0
	for pattern, row := range routeMatrix {
		if row.class != replicationOnly {
			continue
		}
		n++
		_, path, ok := strings.Cut(pattern, " ")
		if !ok {
			path = pattern
		}
		if row.path != "" {
			path = row.path
		}
		path = strings.NewReplacer("{digest}", art.Digest, "{uid}", privRef.Repository.UID).Replace(path)
		for name, hdr := range others {
			if r := do(t, "GET", a+strings.ReplaceAll(path, "{name}", "priv"), nil, hdr); r.code != 401 {
				t.Errorf("GET %s with %s: %d, want 401", path, name, r.code)
			}
		}
		grantedPath := strings.ReplaceAll(path, "{name}", "priv")
		if strings.HasSuffix(grantedPath, "/feed") {
			grantedPath += fmt.Sprintf("?after=%d", head)
		}
		granted := do(t, "GET", a+grantedPath, nil, bearerOf(key))
		switch {
		case pattern == "/api/replication/":
			if granted.code != 404 {
				t.Errorf("an unknown replication route with the key: %d, want 404", granted.code)
			}
		case granted.code != 200:
			t.Errorf("GET %s of a granted repository with the key: %d %s, want 200", path, granted.code, granted.body)
		}
		if strings.Contains(path, "{name}") {
			for _, repo := range []string{"other", "missing"} {
				if r := do(t, "GET", a+strings.ReplaceAll(path, "{name}", repo), nil, bearerOf(key)); r.code != 404 {
					t.Errorf("GET %s of %s with the key: %d, want 404", path, repo, r.code)
				}
			}
		}
	}
	if n < 8 {
		t.Fatalf("only %d replication routes in the matrix", n)
	}
	var list struct{ Repositories []struct{ Name string } }
	mustDo(t, 200, "GET", a+"/api/replication/v1/repositories", "", bearerOf(key)).json(t, &list)
	if len(list.Repositories) != 1 || list.Repositories[0].Name != "priv" {
		t.Errorf("repositories listed to the key: %+v", list)
	}

	// The key is refused everywhere else, however it is presented: every route of the matrix that takes a
	// credential, and the formats.
	keyHdrs := []map[string]string{bearerOf(key), {"Authorization": "Basic " + basic("dr", key)}}
	for pattern, row := range routeMatrix {
		if row.class == public || row.class == replicationOnly {
			continue
		}
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			method, path = "GET", pattern
		}
		if row.path != "" {
			path = row.path
		}
		path = strings.NewReplacer("{name}", "priv", "{id}", "1", "{self}", "dr", "{exc1}", "1", "{exc2}", "2",
			"{req1}", "1", "{req2}", "2").Replace(path)
		body := row.body
		if body == "" || strings.HasPrefix(body, "{exception") {
			body = "{}"
		}
		for _, hdr := range keyHdrs {
			hdr["Content-Type"] = "application/json"
			if r := do(t, method, a+path, strings.NewReader(body), hdr); r.code != 401 {
				t.Errorf("%s %s with the replication key: %d, want 401", method, path, r.code)
			}
		}
	}
	// It is refused as a replication key, not as an unknown one: no other credential store is asked about it.
	if r := mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", bearerOf(key)); !strings.Contains(string(r.body),
		"accepted only by /api/replication/v1") {
		t.Errorf("the refusal does not name the replication API: %s", r.body)
	}
	for _, hdr := range keyHdrs {
		delete(hdr, "Content-Type")
		mustDo(t, 401, "GET", a+"/generic/priv/f.txt", "", hdr)
		mustDo(t, 401, "PUT", a+"/generic/priv/new.txt", "x", hdr)
	}

	// Revoking the key ends it at once; the admin API shows hints and cursors, never secrets.
	var keys struct {
		Keys []struct {
			ID   int64
			Hint string
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/replication/peers/dr/keys", "", admin).json(t, &keys)
	if len(keys.Keys) != 1 || strings.Contains(keys.Keys[0].Hint, key[4:]) {
		t.Fatalf("keys = %+v", keys)
	}
	status := mustDo(t, 200, "GET", a+"/api/v1/replication/status", "", admin)
	if strings.Contains(string(status.body), key) || !strings.Contains(string(status.body), `"priv"`) {
		t.Errorf("status = %s", status.body)
	}
	mustDo(t, 204, "DELETE", a+"/api/v1/replication/peers/dr/keys/"+strconv.FormatInt(keys.Keys[0].ID, 10), "", admin)
	mustDo(t, 401, "GET", a+"/api/replication/v1/info", "", bearerOf(key))

	// The audit log records the key's life.
	audit := mustDo(t, 200, "GET", a+"/api/v1/audit?limit=200", "", admin).body
	for _, action := range []string{"replication.peer.create", "replication.key.create", "replication.key.revoke",
		"replication.key.use"} {
		if !strings.Contains(string(audit), action) {
			t.Errorf("no %s in the audit log", action)
		}
	}
}

// TestReplicationSequencerLeader: of two nodes, one runs the feed's sequencer; a change made on either node reaches
// the feed in order, and the feed is the same from both nodes. Replication settings travel with config-as-code.
func TestReplicationSequencerLeader(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	apply := `repositories:
  - name: libs
    format: generic
    kind: local
    local:
      replication: {enabled: true, peers: [dr]}
`
	mustDo(t, 200, "POST", a+"/api/v1/system/apply", apply, admin)
	var def struct {
		Local struct {
			Replication struct {
				Enabled bool
				Peers   []string
			}
		}
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs", "", admin).json(t, &def)
	if !def.Local.Replication.Enabled || len(def.Local.Replication.Peers) != 1 || def.Local.Replication.Peers[0] != "dr" {
		t.Errorf("libs = %+v", def)
	}
	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"bad","format":"generic","kind":"local",
		"local":{"replication":{"enabled":true,"peers":["Not A Peer"]}}}`, admin)
	// During a rolling upgrade, with a node of an earlier release still serving, replication cannot be turned on,
	// through the API or config-as-code.
	if _, err := nodes[0].app.Pool.Exec(context.Background(), `INSERT INTO nodes (id, version, commit, started_at)
		VALUES ('old-release', 'v0.9.0', 'abc', now())`); err != nil {
		t.Fatal(err)
	}
	r := mustDo(t, 409, "POST", a+"/api/v1/repositories", `{"name":"later","format":"generic","kind":"local",
		"local":{"replication":{"enabled":true,"peers":["dr"]}}}`, admin)
	if !strings.Contains(string(r.body), "old-release (v0.9.0)") {
		t.Errorf("the refusal does not name the old node: %s", r.body)
	}
	if r := do(t, "POST", a+"/api/v1/system/apply", strings.NewReader(strings.ReplaceAll(apply, "name: libs", "name: later")),
		admin); r.code < 400 || !strings.Contains(string(r.body), "old-release") {
		t.Errorf("config-as-code turning replication on beside an old node: %d %s", r.code, r.body)
	}
	if _, err := nodes[0].app.Pool.Exec(context.Background(), "DELETE FROM nodes WHERE id = 'old-release'"); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 201, "POST", a+"/api/v1/repositories", `{"name":"later","format":"generic","kind":"local",
		"local":{"replication":{"enabled":true,"peers":["dr"]}}}`, admin)

	deadline := time.Now().Add(20 * time.Second)
	for !nodes[0].app.Replication.Leading() && !nodes[1].app.Replication.Leading() {
		if time.Now().After(deadline) {
			t.Fatal("no node runs the sequencer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for range 50 {
		if nodes[0].app.Replication.Leading() && nodes[1].app.Replication.Leading() {
			t.Fatal("both nodes run the sequencer")
		}
		time.Sleep(5 * time.Millisecond)
	}

	key := replicationKey(t, a, "dr")
	start := follow(t, b, key, "libs")
	mustDo(t, 201, "PUT", a+"/generic/libs/one.txt", "1", admin)
	mustDo(t, 201, "PUT", b+"/generic/libs/two.txt", "2", admin)
	s1, cursor := waitFeed(t, b, key, "libs", start, "artifact.put", "one.txt")
	s2, cursor := waitFeed(t, a, key, "libs", cursor, "artifact.put", "two.txt")
	if s2 <= s1 {
		t.Errorf("two.txt at seq %d, one.txt at %d: want commit order", s2, s1)
	}
	// Both nodes serve the same feed and snapshot.
	for _, p := range []string{fmt.Sprintf("feed?after=%d", cursor), "snapshot"} {
		var fa, fb json.RawMessage
		mustDo(t, 200, "GET", a+"/api/replication/v1/repositories/libs/"+p, "", bearerOf(key)).json(t, &fa)
		mustDo(t, 200, "GET", b+"/api/replication/v1/repositories/libs/"+p, "", bearerOf(key)).json(t, &fb)
		if string(fa) != string(fb) {
			t.Errorf("%s differs between nodes:\n%s\n%s", p, fa, fb)
		}
	}
}

// TestReplicationFeedFromServices: changes made by the services rather than an upload reach the feed: a cleanup run
// moving an artifact to the trash, a restore from the trash, and a build promotion copying into another repository.
func TestReplicationFeedFromServices(t *testing.T) {
	nodes := cluster(t, 1)
	a := nodes[0].url
	repl := `"local":{"replication":{"enabled":true,"peers":["dr"]}}`
	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local",`+repl+`,
		"cleanup":{"rules":[{"name":"snapshots","paths":["snapshots/**"],"action":"cleanup","olderThan":"30d"}]}}`)
	createRepo(t, a, `{"name":"qa","format":"generic","kind":"local",`+repl+`}`)
	key := replicationKey(t, a, "dr")
	libs, qa := follow(t, a, key, "libs"), follow(t, a, key, "qa")
	mustDo(t, 201, "PUT", a+"/generic/libs/snapshots/old.tgz", "old", admin)
	mustDo(t, 201, "PUT", a+"/generic/libs/snapshots/new.tgz", "new", admin) // the newest of its folder stays
	mustDo(t, 201, "PUT", a+"/generic/libs/app/1/app.jar", "jar", admin)
	if _, err := nodes[0].app.Pool.Exec(context.Background(), `UPDATE artifacts SET updated_at = now() - interval '40 days'
		WHERE path = 'snapshots/old.tgz'`); err != nil {
		t.Fatal(err)
	}

	// Cleanup moves the artifact to the trash: peers delete it.
	mustDo(t, 202, "POST", a+"/api/v1/repositories/libs/cleanup/run", "", admin)
	_, libs = waitFeed(t, a, key, "libs", libs, "artifact.delete", "snapshots/old.tgz")
	// Restored from the trash, it is back.
	var trash struct{ Entries []struct{ ID int64 } }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/libs/trash", "", admin).json(t, &trash)
	if len(trash.Entries) != 1 {
		t.Fatalf("trash = %+v", trash)
	}
	mustDo(t, 200, "POST", a+"/api/v1/repositories/libs/trash/restore", fmt.Sprintf(`{"ids":[%d]}`, trash.Entries[0].ID), admin)
	waitFeed(t, a, key, "libs", libs, "artifact.put", "snapshots/old.tgz")

	// A promotion copies the build's artifacts into the target repository.
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"app","number":"1","close":true,
		"artifacts":[{"repository":"libs","path":"app/1/app.jar"}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/builds/app/1/promote", `{"target":"qa","status":"staged"}`, admin)
	waitFeed(t, a, key, "qa", qa, "artifact.put", "app/1/app.jar")
}
