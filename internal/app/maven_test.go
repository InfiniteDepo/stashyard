// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"crypto/md5"  // #nosec G501 -- Maven's checksum files
	"crypto/sha1" // #nosec G505 -- Maven's checksum files
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type mavenMeta struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Versioning struct {
		Latest   string   `xml:"latest"`
		Release  string   `xml:"release"`
		Versions []string `xml:"versions>version"`
		Snapshot struct {
			Timestamp   string `xml:"timestamp"`
			BuildNumber int    `xml:"buildNumber"`
		} `xml:"snapshot"`
		SnapshotVersions []struct {
			Classifier string `xml:"classifier"`
			Extension  string `xml:"extension"`
			Value      string `xml:"value"`
		} `xml:"snapshotVersions>snapshotVersion"`
	} `xml:"versioning"`
}

func getMeta(t *testing.T, url string) mavenMeta {
	t.Helper()
	r := mustDo(t, 200, "GET", url, "", nil)
	var m mavenMeta
	if err := xml.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("%s: %v\n%s", url, err, r.body)
	}
	return m
}

func sha1Hex(b []byte) string {
	s := sha1.Sum(b) // #nosec G401 -- Maven's checksum
	return hex.EncodeToString(s[:])
}

// TestMavenRepository covers the Maven format through its HTTP protocol on two nodes: deploys with checksums and
// redeploy rules, generated artifact and snapshot metadata, version policies, a remote of a fake upstream with
// checksum verification, a virtual repository that keeps upstream versions of locally hosted artifacts out, and
// the vulnerability gate.
func TestMavenRepository(t *testing.T) {
	up := newUpstream(t)
	jar := []byte("guava 33.0 jar")
	up.files["/com/example/guava/33.0/guava-33.0.jar"] = jar
	up.files["/com/example/guava/33.0/guava-33.0.jar.sha1"] = []byte(sha1Hex(jar) + "  guava-33.0.jar\n")
	up.files["/com/example/guava/33.0/guava-33.0.pom"] = []byte("<project/>")
	up.files["/com/example/guava/34.0/guava-34.0.jar"] = []byte("tampered on the way")
	up.files["/com/example/guava/34.0/guava-34.0.jar.sha1"] = []byte(sha1Hex([]byte("the real 34.0")))
	up.files["/com/example/guava/maven-metadata.xml"] = []byte(`<metadata><groupId>com.example</groupId>` +
		`<artifactId>guava</artifactId><versioning><versions><version>33.0</version><version>34.0</version></versions>` +
		`<lastUpdated>20260101000000</lastUpdated></versioning></metadata>`)
	// The upstream also has a version of an artifact hosted locally, as a dependency confusion attack would.
	up.files["/org/example/lib/9.0/lib-9.0.jar"] = []byte("from the internet")
	up.files["/.meta/prefixes.txt"] = []byte("## repository-prefixes/2.0\n/com/example\n/org/example\n")
	up.files["/org/example/lib/maven-metadata.xml"] = []byte(`<metadata><groupId>org.example</groupId>` +
		`<artifactId>lib</artifactId><versioning><versions><version>9.0</version></versions></versioning></metadata>`)

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"mvn-releases","format":"maven","kind":"local","anonymousRead":true,"local":{"versionPolicy":"releases"}}`)
	createRepo(t, a, `{"name":"mvn-snapshots","format":"maven","kind":"local","anonymousRead":true,"local":{"versionPolicy":"snapshots"}}`)
	createRepo(t, a, `{"name":"mvn-central","format":"maven","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, a, `{"name":"mvn","format":"maven","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["mvn-releases","mvn-snapshots","mvn-central"],"defaultDeploy":"mvn-releases"}}`)
	if r := do(t, "POST", a+"/api/v1/repositories", strings.NewReader(
		`{"name":"g","format":"generic","kind":"local","local":{"versionPolicy":"releases"}}`), admin); r.code != 400 {
		t.Errorf("versionPolicy on a generic repository = %d %s", r.code, r.body)
	}

	// A remote serves its upstream's prefix file (Maven 3.10+), but a virtual repository serves none: its first
	// member's would make clients refuse what the other members hold.
	if r := mustDo(t, 200, "GET", a+"/maven/mvn-central/.meta/prefixes.txt", "", nil); !strings.Contains(string(r.body), "/org/example") {
		t.Errorf("remote prefix file = %q", r.body)
	}
	for _, p := range []string{".meta/prefixes.txt", ".meta/prefixes.txt.sha1", ".meta/prefixes.txt.sha256"} {
		mustDo(t, 404, "GET", b+"/maven/mvn/"+p, "", nil)
		mustDo(t, 404, "HEAD", b+"/maven/mvn/"+p, "", nil)
	}

	// Deploy a release through the virtual repository, as mvn deploy does: file, then checksums.
	lib := []byte("lib 1.0 jar")
	base := "/maven/mvn/org/example/lib/1.0/lib-1.0"
	mustDo(t, 401, "PUT", a+base+".jar", string(lib), nil)
	mustDo(t, 201, "PUT", a+base+".jar", string(lib), admin)
	mustDo(t, 201, "PUT", a+base+".jar.sha1", sha1Hex(lib), admin)
	mustDo(t, 400, "PUT", a+base+".jar.sha1", sha1Hex([]byte("other")), admin)
	mustDo(t, 201, "PUT", a+base+".pom", "<project/>", admin)
	mustDo(t, 201, "PUT", a+"/maven/mvn/org/example/lib/maven-metadata.xml", "<metadata/>", admin)
	mustDo(t, 201, "PUT", a+"/maven/mvn/org/example/lib/maven-metadata.xml.sha1", "anything", admin)
	mustDo(t, 400, "PUT", a+"/maven/mvn/org/example/lib/maven-metadata.xml", "not xml <", admin)
	// The same file again is fine (a retried deploy); different content is refused.
	mustDo(t, 201, "PUT", b+base+".jar", string(lib), admin)
	mustDo(t, 409, "PUT", b+base+".jar", "changed", admin)
	mustDo(t, 400, "PUT", a+"/maven/mvn-releases/org/example/lib/2.0-SNAPSHOT/lib-2.0-SNAPSHOT.jar", "x", admin)
	mustDo(t, 400, "PUT", a+"/maven/mvn-snapshots/org/example/lib/2.0/lib-2.0.jar", "x", admin)
	mustDo(t, 400, "PUT", a+"/maven/mvn-releases/org/example/lib/1.1/lib-1.1.jar", "x",
		with(admin, "X-Checksum-Sha1", sha1Hex([]byte("y"))))
	mustDo(t, 405, "PUT", a+"/maven/mvn-central/org/example/x/1/x-1.jar", "x", admin)

	// Downloads and checksums, on the other node.
	if r := mustDo(t, 200, "GET", b+base+".jar", "", nil); string(r.body) != string(lib) ||
		r.hdr.Get("Content-Type") != "application/java-archive" {
		t.Errorf("jar = %q %s", r.body, r.hdr.Get("Content-Type"))
	}
	if r := mustDo(t, 200, "GET", b+base+".jar.sha1", "", nil); string(r.body) != sha1Hex(lib) {
		t.Errorf("sha1 = %s", r.body)
	}
	m5 := md5.Sum(lib) // #nosec G401 -- Maven's checksum
	if r := mustDo(t, 200, "GET", b+base+".jar.md5", "", nil); string(r.body) != hex.EncodeToString(m5[:]) {
		t.Errorf("md5 = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+base+".jar.sha256", "", nil); string(r.body) != sum(lib) {
		t.Errorf("sha256 = %s", r.body)
	}
	mustDo(t, 404, "GET", b+"/maven/mvn/org/example/lib/1.0/lib-1.0-sources.jar", "", nil)

	// Concurrent deploys of many versions all appear in the generated metadata.
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			v := fmt.Sprintf("1.%d", i+1)
			n := []string{a, b}[i%2]
			mustDo(t, 201, "PUT", n+"/maven/mvn-releases/org/example/lib/"+v+"/lib-"+v+".jar", "jar "+v, admin)
		})
	}
	wg.Wait()
	m := getMeta(t, b+"/maven/mvn-releases/org/example/lib/maven-metadata.xml")
	if m.GroupID != "org.example" || m.ArtifactID != "lib" || len(m.Versioning.Versions) != 21 ||
		m.Versioning.Versions[0] != "1.0" || m.Versioning.Versions[2] != "1.2" || m.Versioning.Latest != "1.20" ||
		m.Versioning.Release != "1.20" {
		t.Errorf("metadata = %+v", m)
	}
	mustDo(t, 204, "DELETE", a+"/maven/mvn-releases/org/example/lib/1.20/lib-1.20.jar", "", admin)
	if m := getMeta(t, b+"/maven/mvn-releases/org/example/lib/maven-metadata.xml"); m.Versioning.Latest != "1.19" {
		t.Errorf("after delete, latest = %s", m.Versioning.Latest)
	}
	sha := mustDo(t, 200, "GET", b+"/maven/mvn-releases/org/example/lib/maven-metadata.xml.sha1", "", nil)
	if meta := mustDo(t, 200, "GET", b+"/maven/mvn-releases/org/example/lib/maven-metadata.xml", "", nil); string(sha.body) != sha1Hex(meta.body) {
		t.Error("metadata checksum does not match the metadata")
	}

	// Snapshots: timestamped builds and the generated snapshot metadata.
	snap := a + "/maven/mvn-snapshots/org/example/lib/2.0-SNAPSHOT/"
	for _, build := range []string{"20261201.100000-1", "20261202.100000-2"} {
		mustDo(t, 201, "PUT", snap+"lib-2.0-"+build+".jar", "jar "+build, admin)
		mustDo(t, 201, "PUT", snap+"lib-2.0-"+build+".pom", "pom "+build, admin)
	}
	mustDo(t, 201, "PUT", snap+"lib-2.0-20261202.100000-2-sources.jar", "sources", admin)
	// A build is immutable (the same content again is fine); only the non-unique snapshot name is replaced.
	mustDo(t, 201, "PUT", snap+"lib-2.0-20261202.100000-2.jar", "jar 20261202.100000-2", admin)
	mustDo(t, 409, "PUT", snap+"lib-2.0-20261202.100000-2.jar", "rebuilt", admin)
	mustDo(t, 201, "PUT", snap+"lib-2.0-SNAPSHOT.zip", "one", admin)
	mustDo(t, 201, "PUT", snap+"lib-2.0-SNAPSHOT.zip", "two", admin)
	mustDo(t, 204, "DELETE", snap+"lib-2.0-SNAPSHOT.zip", "", admin)
	sm := getMeta(t, b+"/maven/mvn/org/example/lib/2.0-SNAPSHOT/maven-metadata.xml")
	if sm.Version != "2.0-SNAPSHOT" || sm.Versioning.Snapshot.BuildNumber != 2 || sm.Versioning.Snapshot.Timestamp != "20261202.100000" ||
		len(sm.Versioning.SnapshotVersions) != 3 {
		t.Errorf("snapshot metadata = %+v", sm)
	}
	for _, sv := range sm.Versioning.SnapshotVersions {
		if sv.Value != "2.0-20261202.100000-2" {
			t.Errorf("snapshot version = %+v", sv)
		}
	}

	// The remote caches files once, verifying the upstream's checksum.
	for range 2 {
		if r := mustDo(t, 200, "GET", b+"/maven/mvn/com/example/guava/33.0/guava-33.0.jar", "", nil); string(r.body) != string(jar) {
			t.Errorf("remote jar = %q", r.body)
		}
	}
	if n := up.count("/com/example/guava/33.0/guava-33.0.jar"); n != 1 {
		t.Errorf("upstream jar fetched %d times", n)
	}
	if r := do(t, "GET", a+"/maven/mvn-central/com/example/guava/34.0/guava-34.0.jar", nil, nil); r.code != 502 {
		t.Errorf("tampered download = %d %s", r.code, r.body)
	}

	// The virtual metadata merges local and remote versions, but the upstream's versions of an artifact hosted
	// locally are left out, and its files are not served through the virtual repository.
	gm := getMeta(t, a+"/maven/mvn/com/example/guava/maven-metadata.xml")
	if strings.Join(gm.Versioning.Versions, ",") != "33.0,34.0" {
		t.Errorf("remote metadata = %+v", gm)
	}
	mustDo(t, 201, "PUT", a+"/maven/mvn/com/example/guava/99.0-internal/guava-99.0-internal.jar", "fork", admin)
	gm = getMeta(t, a+"/maven/mvn/com/example/guava/maven-metadata.xml")
	if strings.Join(gm.Versioning.Versions, ",") != "99.0-internal" {
		t.Errorf("virtual metadata of a locally hosted artifact = %+v", gm.Versioning.Versions)
	}
	lm := getMeta(t, a+"/maven/mvn/org/example/lib/maven-metadata.xml")
	if len(lm.Versioning.Versions) != 21 || lm.Versioning.Latest != "2.0-SNAPSHOT" || lm.Versioning.Release != "1.19" {
		t.Errorf("virtual metadata = %+v", lm.Versioning)
	}
	mustDo(t, 404, "GET", a+"/maven/mvn/org/example/lib/9.0/lib-9.0.jar", "", nil)
	mustDo(t, 200, "GET", a+"/maven/mvn-central/org/example/lib/9.0/lib-9.0.jar", "", nil)

	// The vulnerability gate checks Maven coordinates.
	feed := osvZip(t, `{"id":"GHSA-mvn0-0000-0001","aliases":["CVE-2026-1111"],"modified":"2026-11-01T00:00:00Z",`+
		`"summary":"Problem in vuln-lib","database_specific":{"severity":"CRITICAL"},"affected":[{"package":`+
		`{"ecosystem":"Maven","name":"org.example:vuln-lib"},"ranges":[{"type":"ECOSYSTEM","events":`+
		`[{"introduced":"0"},{"fixed":"1.1"}]}]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=Maven", string(feed), admin)
	mustDo(t, 201, "PUT", a+"/maven/mvn-releases/org/example/vuln-lib/1.0/vuln-lib-1.0.jar", "vulnerable", admin)
	mustDo(t, 201, "PUT", a+"/maven/mvn-releases/org/example/vuln-lib/1.1/vuln-lib-1.1.jar", "fixed", admin)
	if r := do(t, "GET", b+"/maven/mvn/org/example/vuln-lib/1.0/vuln-lib-1.0.jar", nil, nil); r.code != 403 ||
		!strings.Contains(string(r.body), "CVE-2026-1111") || !strings.Contains(r.hdr.Get("X-Stashyard-Blocked-Reason"), "CVE-2026-1111") {
		t.Errorf("vulnerable jar = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", b+"/maven/mvn/org/example/vuln-lib/1.1/vuln-lib-1.1.jar", "", nil)
}

// TestMavenMetadataAndPermissions: uploaded artifact and snapshot metadata never goes stale (only a group's plugin
// metadata is kept), generated metadata lists only versions the caller may read, and remote versions of a locally
// hosted artifact stay hidden from callers who cannot read the local repository.
func TestMavenMetadataAndPermissions(t *testing.T) {
	up := newUpstream(t)
	up.files["/org/example/secret/9.0/secret-9.0.jar"] = []byte("from the internet")
	up.files["/org/example/secret/maven-metadata.xml"] = []byte(`<metadata><groupId>org.example</groupId>` +
		`<artifactId>secret</artifactId><versioning><versions><version>9.0</version></versions></versioning></metadata>`)
	u := cluster(t, 1)[0].url
	createRepo(t, u, `{"name":"mv-local","format":"maven","kind":"local"}`)
	createRepo(t, u, `{"name":"mv-remote","format":"maven","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, u, `{"name":"mv","format":"maven","kind":"virtual","virtual":{"members":["mv-local","mv-remote"]}}`)
	base := u + "/maven/mv-local/org/example/secret/"
	for _, v := range []string{"1.0", "1.1", "2.0"} {
		mustDo(t, 201, "PUT", base+v+"/secret-"+v+".jar", "jar "+v, admin)
	}

	// Snapshot metadata follows the stored builds; an uploaded copy is not kept to go stale.
	build := base + "3.0-SNAPSHOT/secret-3.0-20261201.100000-1.jar"
	mustDo(t, 201, "PUT", build, "build 1", admin)
	mustDo(t, 201, "PUT", base+"3.0-SNAPSHOT/maven-metadata.xml", `<metadata><version>3.0-SNAPSHOT</version>`+
		`<versioning><snapshot><timestamp>20261201.100000</timestamp><buildNumber>1</buildNumber></snapshot></versioning></metadata>`, admin)
	mustDo(t, 200, "GET", base+"3.0-SNAPSHOT/maven-metadata.xml", "", admin)
	mustDo(t, 204, "DELETE", build, "", admin)
	mustDo(t, 404, "GET", base+"3.0-SNAPSHOT/maven-metadata.xml", "", admin)
	// A group's plugin metadata is kept as uploaded.
	plugins := `<metadata><plugins><plugin><name>Example</name><prefix>example</prefix>` +
		`<artifactId>example-maven-plugin</artifactId></plugin></plugins></metadata>`
	mustDo(t, 201, "PUT", u+"/maven/mv-local/org/example/maven-metadata.xml", plugins, admin)
	if r := mustDo(t, 200, "GET", u+"/maven/mv/org/example/maven-metadata.xml", "", admin); !strings.Contains(string(r.body), "<prefix>example</prefix>") {
		t.Errorf("group metadata = %s", r.body)
	}

	// A user who may read 1.x only sees 1.x in the metadata.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"partial","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"secret-1x","repositories":["mv-local"],
		"paths":["org/example/secret/1.*/**","org/example/secret/maven-metadata.xml*"],"grants":[{"user":"partial","actions":["read"]}]}`, admin)
	partial := bearerOf(newKey(t, u, "partial"))
	r := mustDo(t, 200, "GET", base+"maven-metadata.xml", "", partial)
	var m mavenMeta
	if err := xml.Unmarshal(r.body, &m); err != nil || strings.Join(m.Versioning.Versions, ",") != "1.0,1.1" {
		t.Errorf("metadata for a 1.x reader = %s", r.body)
	}
	mustDo(t, 401, "GET", base+"maven-metadata.xml", "", nil)

	// A user who may read the virtual and remote repositories but not the local one still gets no upstream
	// versions of the locally hosted artifact.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"outsider","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"outsider","repositories":["mv","mv-remote"],
		"grants":[{"user":"outsider","actions":["read"]}]}`, admin)
	outsider := bearerOf(newKey(t, u, "outsider"))
	mustDo(t, 404, "GET", u+"/maven/mv/org/example/secret/maven-metadata.xml", "", outsider)
	mustDo(t, 404, "GET", u+"/maven/mv/org/example/secret/9.0/secret-9.0.jar", "", outsider)
	mustDo(t, 200, "GET", u+"/maven/mv-remote/org/example/secret/9.0/secret-9.0.jar", "", outsider)
}
