// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestCleanupCriteria covers each cleanup criterion other than olderThan (which TestCleanup covers) through the
// app: the repository's policy, the preview, a run on the job queue, and what downloads afterwards
// (requirements §3.1, "integration tests for each criterion").
func TestCleanupCriteria(t *testing.T) {
	n := cluster(t, 1)[0]
	u := n.url
	ctx := context.Background()
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := n.app.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// aged sets each path's upload time to the given number of days ago.
	aged := func(t *testing.T, repo string, days map[string]int) {
		t.Helper()
		for p, d := range days {
			exec(t, `UPDATE artifacts SET updated_at = now() - make_interval(days => $3)
				WHERE path = $2 AND repository_id = (SELECT id FROM repositories WHERE name = $1)`, repo, p, d)
		}
	}
	// download fetches a path and writes the download to the database, as the batched recorder does later.
	download := func(t *testing.T, repo, p string) {
		t.Helper()
		mustDo(t, 200, "GET", u+"/generic/"+repo+"/"+p, "", admin)
		if err := n.app.Artifacts.FlushDownloads(ctx); err != nil {
			t.Fatal(err)
		}
	}
	type preview struct {
		Artifacts  int
		Protected  map[string]int
		Candidates []struct{ Path, Rule, Reason string }
	}
	// check previews the repository's policy, expects exactly the paths in want (with reasons containing the
	// given text), runs it, and checks that only those paths are gone.
	check := func(t *testing.T, repo string, all []string, want map[string]string, protected map[string]int) {
		t.Helper()
		var pv preview
		mustDo(t, 200, "GET", u+"/api/v1/repositories/"+repo+"/cleanup/preview", "", admin).json(t, &pv)
		got := map[string]string{}
		for _, c := range pv.Candidates {
			got[c.Path] = c.Reason
		}
		if len(got) != len(want) || pv.Artifacts != len(want) {
			t.Fatalf("preview deletes %v, want %v", got, want)
		}
		for p, reason := range want {
			if r, ok := got[p]; !ok || !strings.Contains(r, reason) {
				t.Errorf("preview of %s: reason %q (planned %v), want one containing %q", p, r, ok, reason)
			}
		}
		for k, v := range protected {
			if pv.Protected[k] != v {
				t.Errorf("protected = %v, want %s: %d", pv.Protected, k, v)
			}
		}

		mustDo(t, 202, "POST", u+"/api/v1/repositories/"+repo+"/cleanup/run", "", admin)
		var runs struct {
			Runs []struct {
				State   string
				Trashed int
			}
		}
		waitFor(t, func() bool {
			mustDo(t, 200, "GET", u+"/api/v1/repositories/"+repo+"/cleanup/runs", "", admin).json(t, &runs)
			return len(runs.Runs) == 1 && runs.Runs[0].State != "running"
		})
		if runs.Runs[0].State != "succeeded" || runs.Runs[0].Trashed != len(want) {
			t.Fatalf("runs = %+v, want one that trashed %d", runs, len(want))
		}
		for _, p := range all {
			code := 200
			if _, gone := want[p]; gone {
				code = 404
			}
			if r := do(t, "GET", u+"/generic/"+repo+"/"+p, nil, admin); r.code != code {
				t.Errorf("after the run, %s = %d, want %d", p, r.code, code)
			}
		}
	}

	t.Run("notDownloadedFor", func(t *testing.T) {
		createRepo(t, u, `{"name":"idle","format":"generic","kind":"local","cleanup":{
			"default":{"action":"cleanup","notDownloadedFor":"30d","allowDeleteLatest":true}}}`)
		all := []string{"never.tgz", "used.tgz", "stale.tgz", "fresh.tgz"}
		for _, p := range all {
			mustDo(t, 201, "PUT", u+"/generic/idle/"+p, "content of "+p, admin)
		}
		aged(t, "idle", map[string]int{"never.tgz": 40, "used.tgz": 40, "stale.tgz": 60})
		download(t, "idle", "used.tgz")
		exec(t, `UPDATE artifacts SET last_downloaded_at = now() - interval '45 days'
			WHERE path = 'stale.tgz' AND repository_id = (SELECT id FROM repositories WHERE name = 'idle')`)
		// fresh.tgz was never downloaded but uploaded now: idle time counts from the upload.
		check(t, "idle", all, map[string]string{"never.tgz": "never downloaded", "stale.tgz": "not downloaded for 45d"}, nil)
	})

	t.Run("keepLatest", func(t *testing.T) {
		createRepo(t, u, `{"name":"latest","format":"generic","kind":"local","cleanup":{
			"default":{"action":"cleanup","keepLatest":2}}}`)
		// Uploaded out of version order: versions are ordered by the ecosystem's rules, not upload time, and
		// 1.10.0 is newer than 1.9.0.
		files := [][2]string{
			{"left-pad/1.10.0.tgz", "pkg:npm/left-pad@1.10.0"},
			{"left-pad/1.2.0.tgz", "pkg:npm/left-pad@1.2.0"},
			{"left-pad/2.0.0.tgz", "pkg:npm/left-pad@2.0.0"},
			{"left-pad/1.9.0.tgz", "pkg:npm/left-pad@1.9.0"},
			{"other/1.0.0.tgz", "pkg:npm/other@1.0.0"},
			{"other/1.1.0.tgz", "pkg:npm/other@1.1.0"},
			// Without coordinates, each file of a folder is a version, ordered by upload time.
			{"builds/a.bin", ""}, {"builds/b.bin", ""}, {"builds/c.bin", ""},
		}
		var all []string
		for _, f := range files {
			if f[1] == "" {
				mustDo(t, 201, "PUT", u+"/generic/latest/"+f[0], "content of "+f[0], admin)
			} else {
				uploadPkg(t, u, "latest", f[0], f[1], nil)
			}
			all = append(all, f[0])
		}
		aged(t, "latest", map[string]int{"builds/a.bin": 3, "builds/b.bin": 2, "builds/c.bin": 1})
		why := "older than the 2 newest versions"
		check(t, "latest", all, map[string]string{"left-pad/1.2.0.tgz": why, "left-pad/1.9.0.tgz": why, "builds/a.bin": why}, nil)
	})

	t.Run("maxSize", func(t *testing.T) {
		createRepo(t, u, `{"name":"sized","format":"generic","kind":"local","cleanup":{
			"default":{"action":"cleanup","maxSize":"250","allowDeleteLatest":true}}}`)
		all := []string{"f1.bin", "f2.bin", "f3.bin", "f4.bin"}
		for _, p := range all {
			mustDo(t, 201, "PUT", u+"/generic/sized/"+p, strings.Repeat(p[:2], 50), admin) // 100 bytes each
		}
		aged(t, "sized", map[string]int{"f1.bin": 40, "f2.bin": 30, "f3.bin": 20, "f4.bin": 10})
		// A download makes f1 the most recently used, so the least recently used are f2, then f3: deleting
		// those two brings 400 bytes down to 200, within 250.
		download(t, "sized", "f1.bin")
		why := "least recently used beyond maxSize"
		check(t, "sized", all, map[string]string{"f2.bin": why, "f3.bin": why}, nil)
		var tree struct{ Entries []struct{ Name string } }
		mustDo(t, 200, "GET", u+"/api/v1/repositories/sized/tree", "", admin).json(t, &tree)
		var left []string
		for _, e := range tree.Entries {
			left = append(left, e.Name)
		}
		if slices.Sort(left); !slices.Equal(left, []string{"f1.bin", "f4.bin"}) {
			t.Errorf("left after the run = %v", left)
		}
	})

	t.Run("prereleaseOnly", func(t *testing.T) {
		createRepo(t, u, `{"name":"pre","format":"generic","kind":"local","cleanup":{
			"default":{"action":"cleanup","prereleaseOnly":true}}}`)
		files := [][2]string{
			{"app/1.0-SNAPSHOT.jar", "pkg:maven/org.example/app@1.0-SNAPSHOT"},
			{"app/1.0.jar", "pkg:maven/org.example/app@1.0"},
			{"app/1.1.jar", "pkg:maven/org.example/app@1.1"},
			{"web/2.0.0-beta.1.tgz", "pkg:npm/web@2.0.0-beta.1"},
			{"web/2.0.0.tgz", "pkg:npm/web@2.0.0"},
			// The newest version of a package is protected even when it is a pre-release.
			{"tool/1.0.tar.gz", "pkg:pypi/tool@1.0"},
			{"tool/2.0rc1.tar.gz", "pkg:pypi/tool@2.0rc1"},
			// A file without coordinates never counts as a pre-release, whatever its name.
			{"notes/1.0.0-beta.txt", ""},
		}
		var all []string
		for _, f := range files {
			if f[1] == "" {
				mustDo(t, 201, "PUT", u+"/generic/pre/"+f[0], "content of "+f[0], admin)
			} else {
				uploadPkg(t, u, "pre", f[0], f[1], nil)
			}
			all = append(all, f[0])
		}
		check(t, "pre", all, map[string]string{"app/1.0-SNAPSHOT.jar": "pre-release 1.0-SNAPSHOT",
			"web/2.0.0-beta.1.tgz": "pre-release 2.0.0-beta.1"}, map[string]int{"newestVersion": 1})
	})
}
