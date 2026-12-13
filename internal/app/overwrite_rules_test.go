// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// TestOverwriteRules checks local.overwriteRules through the API and the docker, maven and generic protocols: the
// first rule whose pattern matches decides, local.allowOverwrite decides for paths no rule matches, the same
// content again is never refused, and a bad pattern is a 400.
func TestOverwriteRules(t *testing.T) {
	n := cluster(t, 1)[0]
	a := n.url

	// Validation: a bad pattern is refused on create and update, naming the rule.
	for body, want := range map[string]string{
		`[{"pattern":"**.jar","allow":true}]`:                            `local.overwriteRules[0]: pattern \"**.jar\": ** must be a whole path segment`,
		`[{"pattern":"ok/**","allow":true},{"pattern":"","allow":true}]`: `local.overwriteRules[1]: pattern \"\" must be non-empty and relative`,
		`[{"pattern":"nightly/","allow":true}]`:                          `local.overwriteRules[0]: pattern \"nightly/\" must not end with /`,
		`[{"pattern":"/abs/**","allow":false}]`:                          `local.overwriteRules[0]: pattern \"/abs/**\" must be non-empty and relative`,
	} {
		r := do(t, "POST", a+"/api/v1/repositories", strings.NewReader(
			`{"name":"bad","format":"generic","kind":"local","local":{"overwriteRules":`+body+`}}`), admin)
		if r.code != 400 || !strings.Contains(string(r.body), want) {
			t.Errorf("create with %s = %d %s, want 400 with %s", body, r.code, r.body, want)
		}
	}

	t.Run("generic", func(t *testing.T) {
		createRepo(t, a, `{"name":"files","format":"generic","kind":"local",
			"local":{"overwriteRules":[{"pattern":"nightly/**","allow":true}]}}`)
		r := mustDo(t, 200, "GET", a+"/api/v1/repositories/files", "", admin)
		if !strings.Contains(string(r.body), `"overwriteRules":[{"pattern":"nightly/**","allow":true}]`) {
			t.Errorf("repository = %s", r.body)
		}
		if r := do(t, "PUT", a+"/api/v1/repositories/files", strings.NewReader(
			`{"local":{"overwriteRules":[{"pattern":"releases/**-final.zip","allow":false}]}}`), admin); r.code != 400 ||
			!strings.Contains(string(r.body), "** must be a whole path segment") {
			t.Errorf("update with a bad pattern = %d %s", r.code, r.body)
		}
		for _, p := range []string{"nightly/build.zip", "nightly/2026/12/build.zip"} {
			mustDo(t, 201, "PUT", a+"/generic/files/"+p, "build 1", admin)
			mustDo(t, 201, "PUT", a+"/generic/files/"+p, "build 2", admin) // a nightly build moves
			if r := mustDo(t, 200, "GET", a+"/generic/files/"+p, "", admin); string(r.body) != "build 2" {
				t.Errorf("%s = %q", p, r.body)
			}
		}
		mustDo(t, 201, "PUT", a+"/generic/files/releases/app-1.0.zip", "1.0", admin)
		mustDo(t, 409, "PUT", a+"/generic/files/releases/app-1.0.zip", "changed", admin) // no rule: allowOverwrite false
		mustDo(t, 201, "PUT", a+"/generic/files/nightlyx/build.zip", "1", admin)
		mustDo(t, 409, "PUT", a+"/generic/files/nightlyx/build.zip", "2", admin)

		// With overwrites allowed by default, a rule makes releases immutable.
		mustDo(t, 200, "PUT", a+"/api/v1/repositories/files", `{"local":{"allowOverwrite":true,
			"overwriteRules":[{"pattern":"releases/**","allow":false}]}}`, admin)
		mustDo(t, 409, "PUT", a+"/generic/files/releases/app-1.0.zip", "changed", admin)
		mustDo(t, 201, "PUT", a+"/generic/files/nightlyx/build.zip", "2", admin)
	})

	t.Run("docker", func(t *testing.T) {
		createRepo(t, a, `{"name":"images","format":"docker","kind":"local","local":{"allowOverwrite":false,
			"overwriteRules":[{"pattern":"**/latest","allow":true},{"pattern":"**/v*","allow":false},
			{"pattern":"team/app/dev-*","allow":true}]}}`)
		config := []byte(`{"architecture":"amd64","os":"linux"}`)
		cfg := pushBlob(t, a, "images/team/app", config, admin)
		l1 := pushBlob(t, a, "images/team/app", []byte("layer one"), admin)
		l2 := pushBlob(t, a, "images/team/app", []byte("layer two"), admin)
		m1 := imageManifest(cfg, len(config), map[string]int{l1: len("layer one")}, nil)
		m2 := imageManifest(cfg, len(config), map[string]int{l2: len("layer two")}, nil)
		put := func(want int, tag string, m []byte) {
			t.Helper()
			r := do(t, "PUT", a+"/v2/images/team/app/manifests/"+tag, bytes.NewReader(m), with(admin, "Content-Type", ociManifest))
			if r.code != want {
				t.Fatalf("push %s = %d %s, want %d", tag, r.code, r.body, want)
			}
		}
		for _, tag := range []string{"latest", "v1.0", "dev", "dev-1"} {
			put(201, tag, m1)
		}
		put(201, "latest", m2) // latest moves
		put(201, "v1.0", m1)   // the same manifest again
		put(409, "v1.0", m2)   // a v* tag is immutable
		put(409, "dev", m2)    // no rule: allowOverwrite false
		put(201, "dev-1", m2)  // rules see <image>/<tag>, not the stored <image>/_tags/<tag>
		d2 := "sha256:" + sum(m2)
		if r := mustDo(t, 200, "GET", a+"/v2/images/team/app/manifests/latest", "", admin); r.hdr.Get("Docker-Content-Digest") != d2 {
			t.Errorf("latest = %s, want %s", r.hdr.Get("Docker-Content-Digest"), d2)
		}
		if r := mustDo(t, 200, "GET", a+"/v2/images/team/app/manifests/v1.0", "", admin); r.hdr.Get("Docker-Content-Digest") != "sha256:"+sum(m1) {
			t.Errorf("v1.0 moved to %s", r.hdr.Get("Docker-Content-Digest"))
		}
	})

	t.Run("maven", func(t *testing.T) {
		// Overwrites allowed by default, SNAPSHOT versions overwritable, every other path (releases) immutable.
		createRepo(t, a, `{"name":"mvn-local","format":"maven","kind":"local","local":{"allowOverwrite":true,
			"overwriteRules":[{"pattern":"**/*-SNAPSHOT/**","allow":true},{"pattern":"**","allow":false}]}}`)
		rel := a + "/maven/mvn-local/org/example/lib/1.0/lib-1.0.jar"
		mustDo(t, 201, "PUT", rel, "release", admin)
		mustDo(t, 201, "PUT", rel, "release", admin) // a retried deploy
		mustDo(t, 409, "PUT", rel, "changed", admin)
		snap := a + "/maven/mvn-local/org/example/lib/2.0-SNAPSHOT/lib-2.0-20261201.120000-1.jar"
		mustDo(t, 201, "PUT", snap, "build 1", admin)
		mustDo(t, 201, "PUT", snap, "build 1 again", admin) // a timestamped snapshot, overwritable by the rule
		if r := mustDo(t, 200, "GET", snap, "", admin); string(r.body) != "build 1 again" {
			t.Errorf("snapshot = %q", r.body)
		}

		// A rule cannot make the non-unique snapshot name immutable: Maven replaces it by design.
		createRepo(t, a, `{"name":"mvn-frozen","format":"maven","kind":"local",
			"local":{"overwriteRules":[{"pattern":"**","allow":false}]}}`)
		nonUnique := a + "/maven/mvn-frozen/org/example/lib/3.0-SNAPSHOT/lib-3.0-SNAPSHOT.jar"
		mustDo(t, 201, "PUT", nonUnique, "one", admin)
		mustDo(t, 201, "PUT", nonUnique, "two", admin)
		stamped := a + "/maven/mvn-frozen/org/example/lib/3.0-SNAPSHOT/lib-3.0-20261201.120000-1.jar"
		mustDo(t, 201, "PUT", stamped, "one", admin)
		mustDo(t, 409, "PUT", stamped, "two", admin)
	})

	t.Run("same content", func(t *testing.T) {
		// Overwrites allowed by default, releases immutable: the same bytes again are a retry, not a conflict.
		createRepo(t, a, `{"name":"same-files","format":"generic","kind":"local","local":{"allowOverwrite":true,
			"overwriteRules":[{"pattern":"releases/**","allow":false}]}}`)
		rel := a + "/generic/same-files/releases/x.zip"
		mustDo(t, 201, "PUT", rel, "release bytes", admin)
		mustDo(t, 201, "PUT", rel, "release bytes", admin)
		mustDo(t, 201, "PUT", rel, "release bytes", with(admin, "Content-Type", "application/zip")) // the stored file stays
		mustDo(t, 201, "PUT", rel, "release bytes", with(admin, "X-Checksum-Sha256", sum([]byte("release bytes"))))
		mustDo(t, 409, "PUT", rel, "other bytes", admin)
		mustDo(t, 409, "PUT", rel, "other bytes", with(admin, "X-Checksum-Sha256", sum([]byte("other bytes"))))
		if r := mustDo(t, 200, "GET", rel, "", admin); string(r.body) != "release bytes" {
			t.Errorf("release = %q", r.body)
		}

		createRepo(t, a, `{"name":"same-npm","format":"npm","kind":"local","local":{"allowOverwrite":true,
			"overwriteRules":[{"pattern":"**","allow":false}]}}`)
		tgz := []byte("lib tarball")
		pub := a + "/npm/same-npm/same-lib"
		mustDo(t, 201, "PUT", pub, npmPublish("same-lib", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}), admin)
		// npm is the exception: a version is published once, as on the npm registry, even with the same tarball.
		mustDo(t, 409, "PUT", pub, npmPublish("same-lib", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}), admin)
		mustDo(t, 409, "PUT", pub, npmPublish("same-lib", "1.0.0", []byte("other tarball"), nil), admin)
		if r := mustDo(t, 200, "GET", pub+"/-/same-lib-1.0.0.tgz", "", admin); string(r.body) != string(tgz) {
			t.Errorf("tarball = %q", r.body)
		}
	})

	t.Run("cocoapods", func(t *testing.T) {
		// Replacing a version's .tar.gz with a .zip deletes the .tar.gz, so both paths must be overwritable.
		spec := `{"name":"Hello","version":"1.0.0","source":{"git":"https://git.example.org/hello.git","tag":"1.0.0"},"source_files":"*.swift"}`
		tgz := podTarGz(t, map[string]string{"Hello.podspec.json": spec, "Hello.swift": "public let hello = 1"})
		var zb bytes.Buffer
		zw := zip.NewWriter(&zb)
		for n, c := range map[string]string{"Hello.podspec.json": spec, "Hello.swift": "public let hello = 2"} {
			f, err := zw.Create(n)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write([]byte(c))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		for rules, want := range map[string]int{
			`[{"pattern":"**/*.zip","allow":true}]`:                                        409,
			`[{"pattern":"**/*.zip","allow":true},{"pattern":"**/*.tar.gz","allow":true}]`: 201,
		} {
			name := "pods-409"
			if want == 201 {
				name = "pods-201"
			}
			createRepo(t, a, `{"name":"`+name+`","format":"cocoapods","kind":"local","local":{"overwriteRules":`+rules+`}}`)
			base := a + "/cocoapods/" + name + "/pods/Hello/1.0.0/"
			mustDo(t, 201, "PUT", base+"Hello-1.0.0.tar.gz", string(tgz), admin)
			mustDo(t, want, "PUT", base+"Hello-1.0.0.zip", zb.String(), admin)
			if want == 409 {
				mustDo(t, 200, "GET", base+"Hello-1.0.0.tar.gz", "", admin) // the immutable archive is still there
			} else {
				mustDo(t, 404, "GET", base+"Hello-1.0.0.tar.gz", "", admin)
				mustDo(t, 200, "GET", base+"Hello-1.0.0.zip", "", admin)
			}
		}
	})

	t.Run("conan", func(t *testing.T) {
		// A completed revision takes a new file only if its manifest may be overwritten too.
		for rules, want := range map[string]int{
			`[{"pattern":"**/extra.txt","allow":true}]`:                                                 409,
			`[{"pattern":"**/extra.txt","allow":true},{"pattern":"**/conanmanifest.txt","allow":true}]`: 201,
		} {
			name := "conan-409"
			if want == 201 {
				name = "conan-201"
			}
			createRepo(t, a, `{"name":"`+name+`","format":"conan","kind":"local","local":{"overwriteRules":`+rules+`}}`)
			base := a + "/conan/" + name + "/v2/conans/hello/1.0/_/_/revisions/hrev1/files/"
			mustDo(t, 201, "PUT", base+"conanfile.py", "recipe", admin)
			mustDo(t, 201, "PUT", base+"conanmanifest.txt", "manifest", admin)
			mustDo(t, want, "PUT", base+"extra.txt", "late", admin)
		}
	})
}
