// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/artifactory/aql"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestContract compares what each endpoint encodes with the hand-written shapes in testdata/contract.json.
func TestContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]json.RawMessage
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{
		"error":   ErrorBody{Errors: []ErrorItem{{Status: 404, Message: "repository not found"}}},
		"version": Version{Version: "7.90.0", Revision: "stashyard-dev", Addons: []string{}},
		"uploadsConfig": struct {
			Supported bool `json:"supported"`
		}{},
		"repositories": []repositoryItem{
			{Key: "libs-release-local", Type: "LOCAL", Description: "Local repository for in-house libraries",
				URL: "https://registry.example.org/artifactory/libs-release-local", PackageType: listPackageType("maven")},
			{Key: "npm-remote", Type: "REMOTE", URL: "https://registry.example.org/artifactory/npm-remote",
				PackageType: listPackageType("npm")},
		},
		"localConfig": repositoryConfig{Key: "libs-release-local", RClass: "local", PackageType: "maven",
			Description: "Local repository for in-house libraries"},
		"remoteConfig": repositoryConfig{Key: "npm-remote", RClass: "remote", PackageType: "npm",
			URL: upstreamURL("https://registry.example.org/npm?token=placeholder")},
		"virtualConfig": repositoryConfig{Key: "libs-virtual", RClass: "virtual", PackageType: "maven",
			Repositories: []string{"libs-release-local", "npm-remote"}, DefaultDeploymentRepo: "libs-release-local"},
		"deploy":         deployOf(),
		"fileInfo":       fileInfoOfContract(),
		"folderInfo":     folderInfoOfContract(),
		"itemProperties": itemPropertiesOfContract(),
		"fileList":       fileListOfContract(),
		"aql":            aqlOfContract(t),
		"aqlLimited":     aqlLimitedOfContract(t),
		"token": tokenResult{AccessToken: "sy_placeholder", ExpiresIn: 3600, Scope: "member-of-groups:*",
			TokenType: "Bearer"},
		"copy": moveResult{Messages: []moveMessage{{Level: "INFO", Message: "copying libs-release-local:/org/acme to " +
			"libs-staging-local:/org/acme completed successfully, 2 artifacts and 0 folders were copied"}}},
	} {
		got, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if err := json.Unmarshal(got, &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(golden[name], &b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s:\n got %s\nwant %s", name, got, golden[name])
		}
	}
}

// deployOf is the deploy answer for the example of the contract, built as deploy builds it.
func deployOf() deployResult {
	h := New(Options{PublicURL: "https://registry.example.org/"})
	c := checksums{SHA1: "0123456789abcdef0123456789abcdef01234567", MD5: "0123456789abcdef0123456789abcdef",
		SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	const key, path = "libs-release-local", "org/acme/lib/1.0/lib-1.0.jar"
	return deployResult{Repo: key, Path: "/" + path, CreatedBy: "deployer",
		Created:     time.Date(2026, 1, 2, 3, 4, 5, 678e6, time.UTC).Format(timeFormat),
		DownloadURI: h.fileURL("", key, path), URI: h.fileURL("api/storage/", key, path),
		MimeType: "application/java-archive", Size: "1024", Checksums: &c, OriginalChecksums: &c}
}

// The storage API's answers for the examples of the contract, built as storage.go builds them.
var (
	contractCreated  = time.Date(2026, 1, 2, 3, 4, 5, 678e6, time.UTC)
	contractModified = time.Date(2026, 2, 3, 4, 5, 6, 789e6, time.UTC)
	contractSums     = checksums{SHA1: "0123456789abcdef0123456789abcdef01234567", MD5: "0123456789abcdef0123456789abcdef",
		SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
)

func contractHandler() *Handler { return New(Options{PublicURL: "https://registry.example.org/"}) }

func fileInfoOfContract() fileInfo {
	h := contractHandler()
	const key, path = "libs-release-local", "org/acme/lib/ver/lib-ver.pom"
	return fileInfo{URI: h.storageURL(key, path), DownloadURI: h.fileURL("", key, path), Repo: key, Path: "/" + path,
		Created: stamp(contractCreated), CreatedBy: "deployer", LastModified: stamp(contractModified),
		ModifiedBy: "deployer", LastUpdated: stamp(contractModified), Size: "1024", MimeType: "application/pom+xml",
		Checksums: contractSums, OriginalChecksums: contractSums}
}

func folderInfoOfContract() folderInfo {
	h := contractHandler()
	children := []artifact.ChildEntry{{Name: "child1", Folder: true, CreatedAt: contractCreated, UpdatedAt: contractCreated},
		{Name: "child2", CreatedAt: contractModified, UpdatedAt: contractModified}}
	created, modified := folderTimes(&repo.Repository{}, "org/acme", children)
	fi := folderInfo{URI: h.storageURL("libs-release-local", "org/acme"), Repo: "libs-release-local", Path: "/org/acme",
		Created: created, LastModified: modified, LastUpdated: modified}
	for _, c := range children {
		fi.Children = append(fi.Children, folderChild{URI: "/" + c.Name, Folder: c.Folder})
	}
	return fi
}

func itemPropertiesOfContract() any {
	h := contractHandler()
	return struct {
		URI        string              `json:"uri"`
		Properties map[string][]string `json:"properties"`
	}{URI: h.storageURL("libs-release-local", "org/acme/lib/ver/lib-ver.pom"),
		Properties: map[string][]string{"p1": {"v1"}, "p2": {"v4"}}}
}

func fileListOfContract() fileList {
	h := contractHandler()
	s := &storageRequest{mdTimestamps: true}
	return fileList{URI: h.storageURL("libs-release-local", "org/acme"), Created: stamp(contractCreated),
		Files: []listEntry{
			h.entry(s, "/archived", artifact.ChildEntry{Folder: true, UpdatedAt: contractModified}),
			h.entry(s, "/doc.txt", artifact.ChildEntry{Size: 253207, UpdatedAt: contractModified,
				SHA1:   "0123456789abcdef0123456789abcdef01234567",
				SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", HasProperties: true}),
		}}
}

// aqlOfContract is the answer to items.find with Artifactory's default fields, as JFrog's AQL documentation shows
// it.
func aqlOfContract(t *testing.T) aqlResult {
	q, err := aql.Parse(`items.find({"repo":"libs-release-local"})`)
	if err != nil {
		t.Fatal(err)
	}
	it := artifact.Item{Path: "org/acme/lib/ver/lib-ver.jar", Size: 75500000, CreatedAt: contractCreated,
		UpdatedAt: contractModified, UploadedBy: "owner@example.com"}
	return aqlResult{Results: []aqlItem{resultItem(q, "libs-release-local", it, nil)},
		Range: aqlRange{StartPos: 0, EndPos: 1, Total: 1}}
}

// aqlLimitedOfContract is the answer with included checksums and properties, a .limit and a trimmed result.
func aqlLimitedOfContract(t *testing.T) aqlResult {
	q, err := aql.Parse(`items.find({"repo":"libs-release-local"}).include("name","repo","path","actual_md5",` +
		`"actual_sha1","sha256","size","type","property").limit(1)`)
	if err != nil {
		t.Fatal(err)
	}
	it := artifact.Item{Path: "lib-ver.pom", Size: 1024, Digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		SHA1: "0123456789abcdef0123456789abcdef01234567", MD5: "0123456789abcdef0123456789abcdef"}
	limit := 1
	return aqlResult{Results: []aqlItem{resultItem(q, "libs-release-local", it, []aqlProperty{{Key: "build.name", Value: "app"}})},
		Range: aqlRange{StartPos: 0, EndPos: 1, Total: 1, Limit: &limit, Notification: trimmedNotice}}
}

func TestPackageTypes(t *testing.T) {
	for format, want := range map[string][2]string{
		"apt": {"debian", "Debian"}, "apk": {"alpine", "Alpine"}, "rubygems": {"gems", "Gems"}, "go": {"go", "Go"},
		"maven": {"maven", "Maven"}, "gitlfs": {"gitlfs", "GitLfs"}, "huggingface": {"huggingface", "Huggingface"},
	} {
		if got := [2]string{packageType(format), listPackageType(format)}; got != want {
			t.Errorf("%s: %v, want %v", format, got, want)
		}
	}
	if !matchesPackageType("maven", "Gradle") || !matchesPackageType("apt", "DEBIAN") || matchesPackageType("apt", "apt") {
		t.Error("matchesPackageType")
	}
}

func TestLookup(t *testing.T) {
	for p, want := range map[string]string{
		"/api/system/ping": "", "/api/repositories": "", "/api/repositories/libs": "libs",
		"/api/repositories/a%2Fb": "a%2Fb",
	} {
		if _, rest, ok := lookup(p); !ok || rest != want {
			t.Errorf("%s: %q %v", p, rest, ok)
		}
	}
	for _, p := range []string{"", "/", "/api", "/api/system/ping/", "/api/repositories/", "/libs/a.txt", "/api/system/usage"} {
		if _, _, ok := lookup(p); ok {
			t.Errorf("%s routed", p)
		}
	}
	for in, want := range map[string]string{"libs": "libs", "Libs%2Dlocal": "Libs-local"} {
		if got, ok := pathSegment(in); !ok || got != want {
			t.Errorf("pathSegment(%q) = %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "a/b", "a%2Fb", "a%2fb", "%zz"} {
		if _, ok := pathSegment(in); ok {
			t.Errorf("pathSegment(%q) accepted", in)
		}
	}
}

func TestJFrogCredential(t *testing.T) {
	for s, want := range map[string]bool{
		"AKCp8placeholder": true, "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln": true, "sy_placeholder": false,
		"eyJonly.one": false, "a-password": false,
	} {
		if jfrogCredential(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}
