// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// jfrogBuildInfo is build info as jf rt build-publish sends it, with one artifact (deployed to key at path with
// sha256) and two dependencies, one without a sha256.
func jfrogBuildInfo(name, number, key, path, sha256 string) string {
	return fmt.Sprintf(`{"version":"1.0.1","name":%q,"number":%q,"agent":{"name":"jfrog-cli-go","version":"2.137.0"},
		"buildAgent":{"name":"GENERIC","version":"2.137.0"},"started":"2026-12-18T10:00:00.000+0100",
		"durationMillis":90000,"url":"https://ci.example.org/runs/7","properties":{"buildInfo.env.CI":"true"},
		"vcs":[{"url":"https://git.example.org/app.git","revision":"abc123","branch":"main","message":"m"}],
		"modules":[{"type":"generic","id":%q,"artifacts":[{"type":"gz","sha1":"x","md5":"y","sha256":%q,
		"name":"app.tar.gz","path":%q,"originalDeploymentRepo":%q},
		{"name":"app.tar.gz","path":%q,"originalDeploymentRepo":%q,"sha256":%q}],
		"dependencies":[{"id":"base.tar.gz","sha256":"%s","sha1":"x"},{"id":"no-sha256.txt","sha1":"x","md5":"y"}]}]}`,
		name, number, name, sha256, path, key, path, key, sha256, strings.Repeat("ab", 32))
}

// TestArtifactoryBuildPublish covers PUT api/build: build info recorded as a closed Stashyard build through the
// native API, with its checks, its errors in Artifactory's shape, and hidden repositories answering like missing ones.
func TestArtifactoryBuildPublish(t *testing.T) {
	w := newFilesWorld(t)
	put := func(body string, hdr map[string]string, query string) resp {
		return do(t, "PUT", w.url+"/artifactory/api/build"+query, strings.NewReader(body),
			withHdr(hdr, "Content-Type", "application/vnd.org.jfrog.artifactory+json"))
	}
	var dep deployJSON
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/app/1.0/app.tar.gz", "app", w.dana).json(t, &dep)
	sum := dep.Checksums["sha256"]

	r := put(jfrogBuildInfo("app", "1", "files", "app/1.0/app.tar.gz", sum), nil, "")
	if r.code != http.StatusUnauthorized || jfrogError(t, r) == "" || r.hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous = %d %s %v", r.code, r.body, r.hdr)
	}

	// Published through an alias, as dana, who may deploy there.
	r = put(jfrogBuildInfo("app", "1", "Files-Local", "app/1.0/app.tar.gz", sum), w.dana, "")
	if r.code != http.StatusNoContent || len(r.body) != 0 {
		t.Fatalf("publish = %d %s", r.code, r.body)
	}
	var b struct {
		Name, Number, VCSRevision, VCSURL, CIURL, CreatedBy string
		StartedAt, FinishedAt                               time.Time
		Closed                                              bool
		Properties                                          map[string]string
		Artifacts                                           []struct{ Repository, Path, Digest string }
		Dependencies                                        []struct{ Repository, Path, Digest string }
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/builds/app/1", "", w.dana).json(t, &b)
	started := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	if !b.Closed || b.CreatedBy != "dana" || b.VCSRevision != "abc123" || b.VCSURL != "https://git.example.org/app.git" ||
		b.CIURL != "https://ci.example.org/runs/7" || !b.StartedAt.Equal(started) ||
		!b.FinishedAt.Equal(started.Add(90*time.Second)) || b.Properties["buildInfo.env.CI"] != "true" {
		t.Errorf("build = %+v", b)
	}
	if len(b.Artifacts) != 1 || b.Artifacts[0].Repository != "files" || b.Artifacts[0].Path != "app/1.0/app.tar.gz" ||
		b.Artifacts[0].Digest != "sha256:"+sum {
		t.Errorf("artifacts = %+v", b.Artifacts)
	}
	if len(b.Dependencies) != 1 || b.Dependencies[0].Path != "base.tar.gz" ||
		b.Dependencies[0].Digest != "sha256:"+strings.Repeat("ab", 32) {
		t.Errorf("dependencies = %+v (the one without a sha256 is left out)", b.Dependencies)
	}
	// jf rt download records dependencies with sha1 and md5 only: a sha1 maps to the sha256 of a file the caller
	// may read, and one only a hidden file has is left out.
	var base deployJSON
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/deps/base.bin", "base", w.dana).json(t, &base)
	mustDo(t, 201, "PUT", w.url+"/artifactory/secret/s.bin", "secret", admin)
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/app/2.0/app.tar.gz", "app2", w.dana).json(t, &dep)
	body := fmt.Sprintf(`{"name":"deps","number":"1","modules":[{"id":"m","artifacts":[{"name":"app.tar.gz",
		"path":"app/2.0/app.tar.gz","originalDeploymentRepo":"files","sha256":%q}],"dependencies":[
		{"id":"base.bin","sha1":%q,"md5":"x"},{"id":"s.bin","sha1":%q}]}]}`, dep.Checksums["sha256"],
		sha1Hex([]byte("base")), sha1Hex([]byte("secret")))
	if r := put(body, w.dana, ""); r.code != http.StatusNoContent {
		t.Fatalf("publish with sha1 dependencies = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/builds/deps/1", "", w.dana).json(t, &b)
	if len(b.Dependencies) != 1 || b.Dependencies[0].Path != "base.bin" ||
		b.Dependencies[0].Digest != "sha256:"+base.Checksums["sha256"] {
		t.Errorf("sha1 dependencies = %+v", b.Dependencies)
	}

	// The build pins its artifact.
	if r := do(t, "DELETE", w.url+"/artifactory/files/app/1.0/app.tar.gz", nil, w.dana); r.code < 400 {
		t.Errorf("delete of a build's artifact = %d %s", r.code, r.body)
	}
	// A number that exists is never replaced.
	r = put(jfrogBuildInfo("app", "1", "files", "app/1.0/app.tar.gz", sum), w.dana, "")
	if r.code != http.StatusConflict || !strings.Contains(jfrogError(t, r), "exists") {
		t.Errorf("publish again = %d %s", r.code, r.body)
	}
	// The sha256 must be the stored content's.
	r = put(jfrogBuildInfo("app", "2", "files", "app/1.0/app.tar.gz", strings.Repeat("0", 64)), w.dana, "")
	if r.code != http.StatusConflict || jfrogError(t, r) == "" {
		t.Errorf("wrong sha256 = %d %s", r.code, r.body)
	}

	// A repository dana may not read answers byte for byte like a missing one; one she may only read, 403.
	hidden := put(jfrogBuildInfo("app", "3", "secret", "a.bin", sum), w.dana, "")
	hiddenPath := put(jfrogBuildInfo("app", "3", "parts", "private/a.bin", sum), w.dana, "")
	missing := put(jfrogBuildInfo("app", "3", "no-such-repo", "a.bin", sum), w.dana, "")
	for name, got := range map[string]resp{"hidden": hidden, "hidden path": hiddenPath} {
		if got.code != http.StatusNotFound || got.code != missing.code || string(got.body) != string(missing.body) {
			t.Errorf("%s = %d %s; missing = %d %s", name, got.code, got.body, missing.code, missing.body)
		}
	}
	for name, c := range map[string]struct {
		hdr  map[string]string
		key  string
		path string
	}{"read only": {w.dana, "ro-files", "a.bin"}, "read-only key": {w.danaRO, "files", "app/1.0/app.tar.gz"}} {
		if r := put(jfrogBuildInfo("app", "4", c.key, c.path, sum), c.hdr, ""); r.code != http.StatusForbidden ||
			jfrogError(t, r) == "" {
			t.Errorf("%s = %d %s", name, r.code, r.body)
		}
	}

	// An ssh Git remote is recorded as its https address.
	body = strings.Replace(jfrogBuildInfo("app", "6", "files", "app/1.0/app.tar.gz", sum),
		"https://git.example.org/app.git", "git@git.example.org:team/app.git", 1)
	if r := put(body, w.dana, ""); r.code != http.StatusNoContent {
		t.Fatalf("publish with an ssh remote = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/builds/app/6", "", w.dana).json(t, &b)
	if b.VCSURL != "https://git.example.org/team/app.git" {
		t.Errorf("vcsUrl of an ssh remote = %q", b.VCSURL)
	}

	// Bounds: the body, and the number of artifacts before any is looked up.
	big := `{"name":"app","number":"7","url":"` + strings.Repeat("x", 16<<20) + `"}`
	if r := put(big, w.dana, ""); r.code != http.StatusBadRequest || !strings.Contains(jfrogError(t, r), "larger than") {
		t.Errorf("a body over 16 MiB = %d %.200s", r.code, r.body)
	}
	many := `{"name":"app","number":"7","modules":[{"id":"m","artifacts":[` +
		strings.TrimSuffix(strings.Repeat(`{"path":"a","originalDeploymentRepo":"no-such-repo"},`, 10_001), ",") + `]}]}`
	if r := put(many, w.dana, ""); r.code != http.StatusBadRequest || !strings.Contains(jfrogError(t, r), "at most") {
		t.Errorf("10,001 artifacts = %d %s", r.code, r.body)
	}

	for name, c := range map[string]struct{ body, query string }{
		"project":    {jfrogBuildInfo("app", "5", "files", "app/1.0/app.tar.gz", sum), "?project=p1"},
		"not JSON":   {"{", ""},
		"no repo":    {`{"name":"app","number":"5","modules":[{"id":"m","artifacts":[{"name":"a","path":"a"}]}]}`, ""},
		"bad name":   {jfrogBuildInfo("my app", "5", "files", "app/1.0/app.tar.gz", sum), ""},
		"bad start":  {`{"name":"app","number":"5","started":"yesterday"}`, ""},
		"no product": {`{"name":"app","number":"5"}`, ""},
	} {
		if r := put(c.body, w.dana, c.query); r.code != http.StatusBadRequest || jfrogError(t, r) == "" {
			t.Errorf("%s = %d %s", name, r.code, r.body)
		}
	}
	if r := do(t, "GET", w.url+"/artifactory/api/build", nil, w.dana); r.code != http.StatusMethodNotAllowed {
		t.Errorf("GET api/build = %d %s", r.code, r.body)
	}
}
