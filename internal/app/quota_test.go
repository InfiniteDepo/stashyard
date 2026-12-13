// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type repoUsage struct {
	Artifacts, Bytes, TrashItems, TrashBytes int64
	Quota                                    *struct{ SoftBytes, HardBytes, SoftArtifacts, HardArtifacts int64 }
	SoftExceeded, HardReached                bool
}

func usageOf(t *testing.T, base, name string) repoUsage {
	t.Helper()
	var u repoUsage
	mustDo(t, 200, "GET", base+"/api/v1/repositories/"+name+"/usage", "", admin).json(t, &u)
	return u
}

// TestQuotas: a generic repository's usage follows uploads, overwrites, deletes, cleanup and restores on both
// nodes; the soft limit warns (header, audit, metric) and the hard limit refuses uploads and restores with 413.
func TestQuotas(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	ctx := context.Background()
	before := string(mustDo(t, 200, "GET", a+"/metrics", "", admin).body)
	refusals, _ := metric(before, "stashyard_quota_refusals_total", `repository="files"`, `limit="bytes"`)
	warnings, _ := metric(before, "stashyard_quota_warnings_total", `repository="files"`)

	for _, bad := range []string{
		`{"name":"bad","format":"generic","kind":"local","local":{"quota":{"softBytes":50,"hardBytes":40}}}`,
		`{"name":"bad","format":"generic","kind":"local","local":{"quota":{"hardBytes":-1}}}`,
		`{"name":"bad","format":"generic","kind":"remote","remote":{"url":"https://registry.example.org"},"local":{"quota":{"hardBytes":1}}}`,
	} {
		mustDo(t, 400, "POST", a+"/api/v1/repositories", bad, admin)
	}
	createRepo(t, a, `{"name":"files","format":"generic","kind":"local","local":{"allowOverwrite":true,
		"quota":{"softBytes":20,"hardBytes":40}},
		"cleanup":{"rules":[{"name":"snap","paths":["snap/**"],"action":"cleanup","olderThan":"30d"}]}}`)
	if u := usageOf(t, b, "files"); u.Quota == nil || u.Quota.HardBytes != 40 || u.Artifacts != 0 || u.HardReached {
		t.Fatalf("new repository = %+v", u)
	}

	put := func(base, p string, size int) resp {
		t.Helper()
		return do(t, "PUT", base+"/generic/files/"+p, bytes.NewReader(bytes.Repeat([]byte("x"), size)), admin)
	}
	if r := put(a, "snap/old.bin", 15); r.code != 201 || r.hdr.Get("X-Stashyard-Quota-Warning") != "" {
		t.Fatalf("first upload = %d %v %s", r.code, r.hdr, r.body)
	}
	r := put(b, "snap/new.bin", 10)
	if r.code != 201 || !strings.Contains(r.hdr.Get("X-Stashyard-Quota-Warning"), "soft limit of 20 bytes") {
		t.Fatalf("over the soft limit = %d %v %s", r.code, r.hdr, r.body)
	}
	var audit struct {
		Entries []struct{ Target, Actor string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=repository.quota.soft", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Target != "files" || audit.Entries[0].Actor != "bootstrap" {
		t.Errorf("audit = %+v", audit)
	}
	if r := put(a, "big.bin", 20); r.code != http.StatusRequestEntityTooLarge || !strings.Contains(string(r.body), "quota") {
		t.Fatalf("over the hard limit = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", a+"/generic/files/big.bin", "", admin)
	if u := usageOf(t, a, "files"); u.Artifacts != 2 || u.Bytes != 25 || !u.SoftExceeded || u.HardReached {
		t.Errorf("after uploads = %+v", u)
	}
	// Overwrites and deletes adjust it.
	if r := put(b, "snap/new.bin", 5); r.code != 201 {
		t.Fatalf("overwrite = %d %s", r.code, r.body)
	}
	if r := put(a, "keep.bin", 20); r.code != 201 {
		t.Fatalf("upload to the limit = %d %s", r.code, r.body)
	}
	if u := usageOf(t, b, "files"); u.Artifacts != 3 || u.Bytes != 40 || !u.HardReached {
		t.Errorf("at the hard limit = %+v", u)
	}
	if r := put(a, "one-more.bin", 1); r.code != 413 {
		t.Errorf("one byte over = %d", r.code)
	}
	mustDo(t, 204, "DELETE", b+"/generic/files/keep.bin", "", admin)
	if u := usageOf(t, a, "files"); u.Artifacts != 2 || u.Bytes != 20 || u.HardReached || u.SoftExceeded {
		t.Errorf("after delete = %+v", u)
	}

	// Cleanup moves the old file to the trash: counted apart, not toward the quota.
	if _, err := nodes[0].app.Pool.Exec(ctx, `UPDATE artifacts SET updated_at = now() - interval '40 days'
		WHERE path = 'snap/old.bin'`); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 202, "POST", a+"/api/v1/repositories/files/cleanup/run", "", admin)
	var u repoUsage
	waitFor(t, func() bool { u = usageOf(t, b, "files"); return u.TrashItems == 1 })
	if u.Artifacts != 1 || u.Bytes != 5 || u.TrashBytes != 15 {
		t.Fatalf("after cleanup = %+v", u)
	}
	// Restoring it would go over the hard limit once the space is used again, so it is refused until space is freed.
	if r := put(b, "filler.bin", 30); r.code != 201 {
		t.Fatalf("filler = %d %s", r.code, r.body)
	}
	var trash struct{ Entries []struct{ ID int64 } }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/files/trash", "", admin).json(t, &trash)
	restore := fmt.Sprintf(`{"ids":[%d]}`, trash.Entries[0].ID)
	if r := do(t, "POST", a+"/api/v1/repositories/files/trash/restore", strings.NewReader(restore), admin); r.code != 413 {
		t.Fatalf("restore over the hard limit = %d %s", r.code, r.body)
	}
	if u := usageOf(t, a, "files"); u.Bytes != 35 || u.TrashItems != 1 {
		t.Errorf("after a refused restore = %+v", u)
	}
	mustDo(t, 204, "DELETE", a+"/generic/files/filler.bin", "", admin)
	r = mustDo(t, 200, "POST", b+"/api/v1/repositories/files/trash/restore", restore, admin)
	if u := usageOf(t, a, "files"); u.Artifacts != 2 || u.Bytes != 20 || u.TrashItems != 0 || u.TrashBytes != 0 {
		t.Errorf("after restore = %+v", u)
	}

	// Raising the limit takes effect on every node at once.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/files", `{"local":{"allowOverwrite":true,"quota":{"hardBytes":1000}}}`, admin)
	if r := put(b, "big.bin", 100); r.code != 201 || r.hdr.Get("X-Stashyard-Quota-Warning") != "" {
		t.Errorf("after raising the limit = %d %v %s", r.code, r.hdr, r.body)
	}

	// The system storage report and the metrics read the same counters.
	var st struct {
		Repositories []struct {
			Repository string
			Bytes      int64
			Quota      *struct{ HardBytes int64 }
		}
	}
	mustDo(t, 200, "GET", b+"/api/v1/system/storage", "", admin).json(t, &st)
	if len(st.Repositories) != 1 || st.Repositories[0].Bytes != 120 || st.Repositories[0].Quota.HardBytes != 1000 {
		t.Errorf("storage = %+v", st)
	}
	nodes[0].app.Metrics.Refresh(ctx)
	m := string(mustDo(t, 200, "GET", a+"/metrics", "", admin).body)
	for _, c := range []struct {
		name   string
		labels []string
		want   float64
	}{
		{"stashyard_repository_bytes", []string{`repository="files"`}, 120},
		{"stashyard_repository_artifacts", []string{`repository="files"`}, 3},
		{"stashyard_repository_quota_bytes", []string{`repository="files"`, `limit="hard"`}, 1000},
		// Counters are per process, which both nodes share here: big.bin, one-more.bin and the restore were
		// refused; new.bin, keep.bin and filler.bin left the repository over its soft limit.
		{"stashyard_quota_refusals_total", []string{`repository="files"`, `limit="bytes"`}, refusals + 3},
		{"stashyard_quota_warnings_total", []string{`repository="files"`}, warnings + 3},
	} {
		if v, ok := metric(m, c.name, c.labels...); !ok || v != c.want {
			t.Errorf("%s%v = %v (found %v), want %v", c.name, c.labels, v, ok, c.want)
		}
	}
	if _, ok := metric(m, "stashyard_repository_quota_bytes", `repository="files"`, `limit="soft"`); ok {
		t.Error("a soft limit that was removed is still reported")
	}

	// Deleting the repository drops its quota counters on every node.
	mustDo(t, 204, "DELETE", a+"/api/v1/repositories/files", "", admin)
	waitFor(t, func() bool {
		m := string(mustDo(t, 200, "GET", b+"/metrics", "", admin).body)
		_, refusals := metric(m, "stashyard_quota_refusals_total", `repository="files"`)
		_, warnings := metric(m, "stashyard_quota_warnings_total", `repository="files"`)
		return !refusals && !warnings
	})
}

// TestQuotaRefusalPerFormat: each client protocol answers an upload over a hard quota with 413 and stores nothing.
func TestQuotaRefusalPerFormat(t *testing.T) {
	n := cluster(t, 1)[0]
	quota := `"local":{"quota":{"hardBytes":100}}`
	big := bytes.Repeat([]byte("z"), 200)

	createRepo(t, n.url, `{"name":"js","format":"npm","kind":"local",`+quota+`}`)
	r := do(t, "PUT", n.url+"/npm/js/big-lib", strings.NewReader(npmPublish("big-lib", "1.0.0", big, map[string]string{"latest": "1.0.0"})), admin)
	if r.code != 413 || !strings.Contains(string(r.body), "quota") {
		t.Errorf("npm publish = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", n.url+"/npm/js/big-lib", "", admin)
	mustDo(t, 201, "PUT", n.url+"/npm/js/small-lib", npmPublish("small-lib", "1.0.0", []byte("small"), map[string]string{"latest": "1.0.0"}), admin)

	createRepo(t, n.url, `{"name":"images","format":"docker","kind":"local",`+quota+`}`)
	d := "sha256:" + sum(big)
	r = do(t, "POST", n.url+"/v2/images/app/blobs/uploads/?digest="+d, bytes.NewReader(big), admin)
	if r.code != 413 || !strings.Contains(string(r.body), `"DENIED"`) || !strings.Contains(string(r.body), "quota") {
		t.Errorf("docker blob push = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "HEAD", n.url+"/v2/images/app/blobs/"+d, "", admin)

	createRepo(t, n.url, `{"name":"mvn","format":"maven","kind":"local",`+quota+`}`)
	if r := do(t, "PUT", n.url+"/maven/mvn/org/example/lib/1.0/lib-1.0.jar", bytes.NewReader(big), admin); r.code != 413 {
		t.Errorf("maven deploy = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", n.url+"/maven/mvn/org/example/lib/1.0/lib-1.0.jar", "", admin)

	createRepo(t, n.url, `{"name":"gen","format":"generic","kind":"local",`+quota+`}`)
	if r := do(t, "PUT", n.url+"/generic/gen/f.bin", bytes.NewReader(big), admin); r.code != 413 {
		t.Errorf("generic upload = %d %s", r.code, r.body)
	}
}

// TestQuotaConcurrentUploadsTwoNodes: parallel uploads through two nodes fill a repository exactly to its hard
// limit and no further.
func TestQuotaConcurrentUploadsTwoNodes(t *testing.T) {
	nodes := cluster(t, 2)
	createRepo(t, nodes[0].url, `{"name":"race","format":"generic","kind":"local","local":{"quota":{"hardBytes":1000}}}`)
	const uploads, size = 30, 100
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range uploads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := bytes.Repeat([]byte{byte('a' + i%26)}, size)
			r := do(t, "PUT", fmt.Sprintf("%s/generic/race/f%d", nodes[i%2].url, i), bytes.NewReader(body), admin)
			mu.Lock()
			codes[r.code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	u := usageOf(t, nodes[1].url, "race")
	if codes[201] != 10 || codes[413] != uploads-10 || u.Bytes != 1000 || u.Artifacts != 10 {
		t.Errorf("codes %v, usage %+v", codes, u)
	}
}

// TestQuotaRestoreRacesUploads: a trash restore and uploads of the same paths, racing in opposite orders on two
// nodes in a repository with a hard limit, finish without deadlocks: each path ends up restored or uploaded.
func TestQuotaRestoreRacesUploads(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	ctx := context.Background()
	createRepo(t, a, `{"name":"race","format":"generic","kind":"local","local":{"quota":{"hardBytes":1000000}}}`)
	const files = 20
	conflicts := 0
	for round := range 5 {
		dir := fmt.Sprintf("r%d/", round)
		for i := range files {
			mustDo(t, 201, "PUT", fmt.Sprintf("%s/generic/race/%sf%02d", a, dir, i), "trashed", admin)
		}
		// Into the trash, as a cleanup run would move them.
		if _, err := nodes[0].app.Pool.Exec(ctx, `WITH d AS (DELETE FROM artifacts WHERE starts_with(path, $1) RETURNING *)
			INSERT INTO trash (repository_id, path, blob_digest, size, content_type, metadata, created_at, updated_at,
				expires_at, deleted_by) SELECT repository_id, path, blob_digest, size, content_type, metadata, created_at,
				updated_at, now() + interval '1 day', 'test' FROM d`, dir); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var restored struct{ Restored, Conflicts []string }
		wg.Go(func() {
			r := do(t, "POST", b+"/api/v1/repositories/race/trash/restore", strings.NewReader(`{"prefix":"`+dir+`"}`), admin)
			if r.code != 200 {
				t.Errorf("restore = %d %s", r.code, r.body)
				return
			}
			r.json(t, &restored)
		})
		uploaded := make([]bool, files)
		for i := files - 1; i >= 0; i-- {
			wg.Go(func() {
				r := do(t, "PUT", fmt.Sprintf("%s/generic/race/%sf%02d", a, dir, i), strings.NewReader("uploaded"), admin)
				switch r.code {
				case 201:
					uploaded[i] = true
				case 409: // restored first
				default:
					t.Errorf("upload = %d %s", r.code, r.body)
				}
			})
		}
		wg.Wait()
		if t.Failed() {
			return
		}
		n := 0
		for _, u := range uploaded {
			if u {
				n++
			}
		}
		if len(restored.Restored)+n != files || len(restored.Conflicts) != n {
			t.Fatalf("round %d: restored %d, conflicts %d, uploaded %d", round, len(restored.Restored), len(restored.Conflicts), n)
		}
		conflicts += n // their trash entries are kept
	}
	if u := usageOf(t, a, "race"); u.Artifacts != 5*files || u.TrashItems != int64(conflicts) {
		t.Errorf("usage = %+v", u)
	}
}

// setQuota replaces a local repository's quota, keeping nothing else (the tests' repositories have no other
// local settings).
func setQuota(t *testing.T, base, name, quota string) {
	t.Helper()
	mustDo(t, 200, "PUT", base+"/api/v1/repositories/"+name, `{"local":{"quota":`+quota+`}}`, admin)
}

// TestQuotaTagsAndDistTags: files a client adds by naming existing content (a Docker tag, an npm dist-tag) are
// checked like uploads, so they cannot add files or bytes past a hard limit.
func TestQuotaTagsAndDistTags(t *testing.T) {
	n := cluster(t, 1)[0]

	createRepo(t, n.url, `{"name":"images","format":"docker","kind":"local"}`)
	config := []byte(`{"architecture":"amd64","os":"linux"}`)
	cfg := pushBlob(t, n.url, "images/app", config, admin)
	layer := bytes.Repeat([]byte("layer"), 100)
	l := pushBlob(t, n.url, "images/app", layer, admin)
	man := imageManifest(cfg, len(config), map[string]int{l: len(layer)}, nil)
	md := "sha256:" + sum(man)
	r := do(t, "PUT", n.url+"/v2/images/app/manifests/v1", bytes.NewReader(man), with(admin, "Content-Type", ociManifest))
	if r.code != 201 {
		t.Fatalf("push = %d %s", r.code, r.body)
	}
	u := usageOf(t, n.url, "images")
	setQuota(t, n.url, "images", fmt.Sprintf(`{"hardArtifacts":%d}`, u.Artifacts))
	r = do(t, "PUT", n.url+"/v2/images/app/manifests/v2", bytes.NewReader(man), with(admin, "Content-Type", ociManifest))
	if r.code != 413 || !strings.Contains(string(r.body), `"DENIED"`) {
		t.Errorf("another tag over the limit = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", n.url+"/v2/images/app/manifests/v2", "", admin)
	mustDo(t, 200, "GET", n.url+"/v2/images/app/manifests/"+md, "", admin) // the manifest stays
	if got := usageOf(t, n.url, "images"); got.Artifacts != u.Artifacts {
		t.Errorf("usage after a refused tag = %+v, before %+v", got, u)
	}

	createRepo(t, n.url, `{"name":"js","format":"npm","kind":"local"}`)
	mustDo(t, 201, "PUT", n.url+"/npm/js/lib", npmPublish("lib", "1.0.0", []byte("lib"), map[string]string{"latest": "1.0.0"}), admin)
	setQuota(t, n.url, "js", fmt.Sprintf(`{"hardBytes":%d}`, usageOf(t, n.url, "js").Bytes))
	if r := do(t, "PUT", n.url+"/npm/js/-/package/lib/dist-tags/stable", strings.NewReader(`"1.0.0"`), admin); r.code != 413 {
		t.Errorf("dist-tag over the limit = %d %s", r.code, r.body)
	}
	setQuota(t, n.url, "js", `{}`)
	mustDo(t, 200, "PUT", n.url+"/npm/js/-/package/lib/dist-tags/stable", `"1.0.0"`, admin)
}

// TestQuotaUsageNeedsTheWholeRepository: a reader limited to some paths may not see repository totals.
func TestQuotaUsageNeedsTheWholeRepository(t *testing.T) {
	n := cluster(t, 1)[0]
	createRepo(t, n.url, `{"name":"files","format":"generic","kind":"local"}`)
	mustDo(t, 201, "POST", n.url+"/api/v1/users", `{"username":"part","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", n.url+"/api/v1/users", `{"username":"whole","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", n.url+"/api/v1/permissions", `{"name":"part","repositories":["files"],"paths":["pub/**"],
		"grants":[{"user":"part","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", n.url+"/api/v1/permissions", `{"name":"whole","repositories":["files"],
		"grants":[{"user":"whole","actions":["read"]}]}`, admin)
	mustDo(t, 403, "GET", n.url+"/api/v1/repositories/files/usage", "", map[string]string{"Authorization": "Basic " + basic("part", userPW)})
	mustDo(t, 200, "GET", n.url+"/api/v1/repositories/files/usage", "", map[string]string{"Authorization": "Basic " + basic("whole", userPW)})
}
