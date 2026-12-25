// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"crypto/md5" //nolint:gosec // G501: CocoaPods shards its Specs folders by the MD5 of the pod name.
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// filterProbe is a client request for a package a remote's include or exclude patterns rule out.
type filterProbe struct {
	method, path, body string
	want               int // the status the client gets; 404 unless set
	// wantBody, if set, is text the response must contain (a batch API answers 200 with a per-object error).
	wantBody string
}

// TestRemoteIncludeExclude covers a remote's include and exclude patterns in every format (requirements §3): a
// package the patterns rule out is not found, and its upstream is never asked, neither for its metadata nor for its
// files. Each format matches its own kind of path (docs/formats/<name>.md); the generic case is also covered with a
// working upstream in TestRemoteCachesAndSingleFlight.
func TestRemoteIncludeExclude(t *testing.T) {
	u := cluster(t, 1)[0].url
	const oid = "4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393"
	podShard := func(name string) string {
		s := md5.Sum([]byte(name)) //nolint:gosec // G401: see the import.
		h := hex.EncodeToString(s[:])
		return h[0:1] + "/" + h[1:2] + "/" + h[2:3]
	}
	get := func(p string) filterProbe { return filterProbe{method: "GET", path: p} }
	cases := []struct {
		format  string
		urlPath string   // appended to the upstream's URL in remote.url
		exclude []string // patterns that rule out the probed package, in the format's own path terms
		probes  func(repo, upstreamHost string) []filterProbe
	}{
		{"generic", "", []string{"blocked/**"}, func(r, host string) []filterProbe {
			return []filterProbe{get("/generic/" + r + "/blocked/tool-1.0.tgz")}
		}},
		{"maven", "", []string{"com/example/blocked/**"}, func(r, host string) []filterProbe {
			b := "/maven/" + r + "/com/example/blocked/"
			return []filterProbe{get(b + "maven-metadata.xml"), get(b + "1.0/blocked-1.0.pom"), get(b + "1.0/blocked-1.0.jar")}
		}},
		{"npm", "", []string{"blocked/**", "@example-org/**"}, func(r, host string) []filterProbe {
			b := "/npm/" + r + "/"
			return []filterProbe{get(b + "blocked"), get(b + "blocked/-/blocked-1.0.0.tgz"), get(b + "@example-org%2futil"),
				get(b + "@example-org/util/-/util-1.0.0.tgz")}
		}},
		{"pypi", "", []string{"blocked/**"}, func(r, host string) []filterProbe {
			b := "/pypi/" + r + "/"
			return []filterProbe{get(b + "simple/blocked/"), get(b + "pypi/blocked/json"), get(b + "packages/blocked/blocked-1.0.tar.gz")}
		}},
		{"rubygems", "", []string{"blocked/**"}, func(r, host string) []filterProbe {
			b := "/rubygems/" + r + "/"
			return []filterProbe{get(b + "info/blocked"), get(b + "gems/blocked-1.0.0.gem"),
				get(b + "quick/Marshal.4.8/blocked-1.0.0.gemspec.rz")}
		}},
		{"go", "", []string{"example.org/blocked/**"}, func(r, host string) []filterProbe {
			b := "/go/" + r + "/example.org/blocked/"
			return []filterProbe{get(b + "@v/list"), get(b + "@latest"), get(b + "@v/v1.0.0.info"), get(b + "@v/v1.0.0.mod"),
				get(b + "@v/v1.0.0.zip")}
		}},
		{"nuget", "", []string{"blocked.lib/**"}, func(r, host string) []filterProbe {
			b := "/nuget/" + r + "/"
			return []filterProbe{get(b + "v3-flatcontainer/blocked.lib/index.json"), get(b + "v3/registration/blocked.lib/index.json"),
				get(b + "v3-flatcontainer/blocked.lib/1.0.0/blocked.lib.1.0.0.nupkg")}
		}},
		{"cargo", "", []string{"blocked/**"}, func(r, host string) []filterProbe {
			b := "/cargo/" + r + "/"
			return []filterProbe{get(b + "index/bl/oc/blocked"), get(b + "api/v1/crates/blocked/1.0.0/download")}
		}},
		{"helm", "", []string{"blocked/**"}, func(r, host string) []filterProbe {
			return []filterProbe{get("/helm/" + r + "/charts/blocked-1.0.0.tgz")}
		}},
		{"docker", "", []string{"library/blocked/**"}, func(r, host string) []filterProbe {
			b := "/v2/" + r + "/library/blocked/"
			return []filterProbe{get(b + "manifests/latest"),
				// A tag list answers 200 with the cached tags (none) whether or not the upstream was asked, so for
				// this probe it is the check after the probes, that the upstream was never asked, that matters.
				{method: "GET", path: b + "tags/list", want: 200, wantBody: `"tags":[]`},
				get(b + "blobs/sha256:" + strings.Repeat("ab", 32))}
		}},
		{"apt", "", []string{"pool/main/b/blocked/**"}, func(r, host string) []filterProbe {
			return []filterProbe{get("/apt/" + r + "/pool/main/b/blocked/blocked_1.0_amd64.deb")}
		}},
		{"apk", "", []string{"*/main/*/blocked-*"}, func(r, host string) []filterProbe {
			return []filterProbe{get("/apk/" + r + "/v3.20/main/x86_64/blocked-1.0-r0.apk")}
		}},
		{"rpm", "", []string{"Packages/blocked-*"}, func(r, host string) []filterProbe {
			return []filterProbe{get("/rpm/" + r + "/Packages/blocked-1.0-1.x86_64.rpm")}
		}},
		{"conda", "", []string{"*/blocked-*"}, func(r, host string) []filterProbe {
			b := "/conda/" + r + "/"
			return []filterProbe{get(b + "linux-64/blocked-1.0-0.conda"), get(b + "noarch/blocked-1.0-0.tar.bz2")}
		}},
		{"composer", "", []string{"acme/blocked/**"}, func(r, host string) []filterProbe {
			b := "/composer/" + r + "/"
			return []filterProbe{get(b + "p2/acme/blocked.json"), get(b + "p2/acme/blocked~dev.json"),
				get(b + "dists/acme/blocked/1.0.0-ref100.zip")}
		}},
		{"terraform", "", []string{"modules/acme/blocked/**", "providers/*/acme/**"}, func(r, host string) []filterProbe {
			return []filterProbe{
				get("/terraform/v1/modules/" + r + "__acme/blocked/aws/versions"),
				get("/terraform/v1/modules/" + r + "__acme/blocked/aws/1.0.0/download"),
				get("/terraform/" + r + "/modules/acme/blocked/aws/1.0.0.tar.gz"),
				// A remote serves the providers of its upstream's host.
				get("/terraform/" + r + "/providers/" + host + "/acme/widget/index.json"),
				get("/terraform/" + r + "/providers/" + host + "/acme/widget/1.0.0.json"),
			}
		}},
		{"conan", "", []string{"blocked/**"}, func(r, host string) []filterProbe {
			b := "/conan/" + r + "/v2/conans/blocked/1.0/_/_/"
			return []filterProbe{get(b + "latest"), get(b + "revisions"), get(b + "revisions/rev1/files/conanfile.py"),
				get(b + "revisions/rev1/packages/pkg1/revisions/prev1/files/conan_package.tgz")}
		}},
		{"cocoapods", "", []string{"Blocked*/"}, func(r, host string) []filterProbe {
			b := "/cocoapods/" + r + "/"
			return []filterProbe{get(b + "Specs/" + podShard("BlockedKit") + "/BlockedKit/1.0.0/BlockedKit.podspec.json"),
				get(b + "pods/BlockedKit/1.0.0/BlockedKit-1.0.0.tar.gz")}
		}},
		{"pub", "", []string{"blocked/"}, func(r, host string) []filterProbe {
			b := "/pub/" + r + "/"
			return []filterProbe{get(b + "api/packages/blocked"),
				get(b + "packages/blocked/versions/1.0.0.tar.gz")}
		}},
		{"swift", "", []string{"acme/**"}, func(r, host string) []filterProbe {
			b := "/swift/" + r + "/acme/blocked"
			return []filterProbe{get(b), get(b + "/1.0.0"), get(b + "/1.0.0/Package.swift"), get(b + "/1.0.0.zip")}
		}},
		{"cran", "", []string{"blocked/"}, func(r, host string) []filterProbe {
			b := "/cran/" + r + "/src/contrib/"
			return []filterProbe{get(b + "blocked_1.0.tar.gz"), get(b + "Archive/blocked/blocked_0.9.tar.gz")}
		}},
		{"huggingface", "", []string{"models/acme/**", "datasets/acme/**"}, func(r, host string) []filterProbe {
			b := "/huggingface/" + r + "/"
			return []filterProbe{get(b + "api/models/acme/blocked"), get(b + "api/models/acme/blocked/revision/main"),
				get(b + "acme/blocked/resolve/main/config.json"), get(b + "api/datasets/acme/blocked"),
				get(b + "datasets/acme/blocked/resolve/main/data.csv")}
		}},
		{"gitlfs", "/acme/model.git/info/lfs", []string{"objects/**/" + oid}, func(r, host string) []filterProbe {
			b := "/gitlfs/" + r + "/objects/"
			return []filterProbe{
				{method: "POST", path: b + "batch", body: lfsBatchBody("download", map[string]int{oid: 5}), want: 200,
					wantBody: `"code":404`},
				get(b + oid),
			}
		}},
		{"ansible", "/api/", []string{"acme/blocked/"}, func(r, host string) []filterProbe {
			b := "/ansible/" + r + "/api/v3/collections/acme/blocked/"
			return []filterProbe{get(b), get(b + "versions/"), get(b + "versions/1.0.0/"),
				get("/ansible/" + r + "/download/acme-blocked-1.0.0.tar.gz")}
		}},
		{"puppet", "", []string{"acme/blocked/"}, func(r, host string) []filterProbe {
			b := "/puppet/" + r + "/v3/"
			// A module with no release is an empty page, as the Forge answers it.
			list := filterProbe{method: "GET", path: b + "releases?module=acme-blocked", want: 200, wantBody: `"results":[]`}
			return []filterProbe{list, get(b + "modules/acme-blocked"),
				get(b + "releases/acme-blocked-1.0.0"), get(b + "files/acme-blocked-1.0.0.tar.gz")}
		}},
		{"chef", "", []string{"blocked/"}, func(r, host string) []filterProbe {
			b := "/chef/" + r + "/api/v1/cookbooks/blocked"
			return []filterProbe{get(b), get(b + "/versions/1.0.0"), get(b + "/versions/1_0_0/download")}
		}},
		{"bazel", "", []string{"blocked/"}, func(r, host string) []filterProbe {
			b := "/bazel/" + r + "/"
			return []filterProbe{get(b + "modules/blocked/metadata.json"), get(b + "modules/blocked/1.0.0/MODULE.bazel"),
				get(b + "modules/blocked/1.0.0/source.json"), get(b + "files/blocked/1.0.0/blocked-1.0.0.tar.gz")}
		}},
		{"hex", "", []string{"blocked/"}, func(r, host string) []filterProbe {
			b := "/hex/" + r + "/"
			return []filterProbe{get(b + "packages/blocked"), get(b + "tarballs/blocked-1.0.0.tar")}
		}},
		{"vagrant", "", []string{"acme/blocked/"}, func(r, host string) []filterProbe {
			b := "/vagrant/" + r + "/"
			return []filterProbe{get(b + "api/v2/vagrant/acme/blocked"),
				get(b + "boxes/acme/blocked/1.0.0/virtualbox/amd64.box")}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			// Without patterns, each probe reaches the upstream: the probes ask for something the remote fetches.
			for _, mode := range []string{"none", "exclude", "include"} {
				var (
					mu   sync.Mutex
					hits []string
				)
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					hits = append(hits, r.Method+" "+r.URL.RequestURI())
					mu.Unlock()
					http.NotFound(w, r)
				}))
				t.Cleanup(up.Close)
				name := tc.format + "-" + mode
				// With include, the probed package is outside what the patterns let in.
				patterns := tc.exclude
				if mode == "include" {
					patterns = []string{"zz-only-this/**"}
				}
				pj := `["` + strings.Join(patterns, `","`) + `"]`
				filter := fmt.Sprintf(`,%q:%s`, mode, pj)
				if mode == "none" {
					filter = ""
				}
				createRepo(t, u, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"remote","remote":{"url":%q%s}}`,
					name, tc.format, up.URL+tc.urlPath, filter))
				for _, p := range tc.probes(name, strings.TrimPrefix(up.URL, "http://")) {
					mu.Lock()
					before := len(hits)
					mu.Unlock()
					want := p.want
					if want == 0 {
						want = http.StatusNotFound
					}
					var r resp
					if p.body != "" {
						r = do(t, p.method, u+p.path, strings.NewReader(p.body),
							map[string]string{"Authorization": admin["Authorization"], "Content-Type": "application/vnd.git-lfs+json",
								"Accept": "application/vnd.git-lfs+json"})
					} else {
						r = do(t, p.method, u+p.path, nil, admin)
					}
					mu.Lock()
					asked := len(hits) > before
					mu.Unlock()
					if mode == "none" {
						if !asked {
							t.Errorf("without patterns, %s %s = %d did not reach the upstream", p.method, p.path, r.code)
						}
						continue
					}
					if r.code != want || !strings.Contains(string(r.body), p.wantBody) {
						t.Errorf("%s: %s %s = %d %.200s, want %d %s", mode, p.method, p.path, r.code, r.body, want, p.wantBody)
					}
				}
				mu.Lock()
				if mode != "none" && len(hits) > 0 {
					t.Errorf("%s %s: the upstream was asked for %q", mode, pj, hits)
				}
				mu.Unlock()
			}
		})
	}
}
