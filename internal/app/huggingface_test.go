// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // git names blobs by SHA-1
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func gitBlob(b []byte) string {
	h := sha1.New() //nolint:gosec // git names blobs by SHA-1
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// hfCommit is the NDJSON body huggingface_hub sends to commit.
func hfCommit(t *testing.T, parent string, ops ...map[string]any) string {
	t.Helper()
	header := map[string]any{"summary": "a commit", "description": ""}
	if parent != "" {
		header["parentCommit"] = parent
	}
	lines := []map[string]any{{"key": "header", "value": header}}
	lines = append(lines, ops...)
	var b strings.Builder
	for _, l := range lines {
		j, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	return b.String()
}

func hfFile(path string, content []byte) map[string]any {
	return map[string]any{"key": "file", "value": map[string]any{"path": path, "content": base64.StdEncoding.EncodeToString(content), "encoding": "base64"}}
}

type hfInfo struct {
	ID       string `json:"id"`
	SHA      string `json:"sha"`
	Siblings []struct {
		RFilename string `json:"rfilename"`
		Size      int64  `json:"size"`
		BlobID    string `json:"blobId"`
		LFS       *struct {
			SHA256 string `json:"sha256"`
		} `json:"lfs"`
	} `json:"siblings"`
}

// TestHuggingFaceRepository covers huggingface_hub's upload flow (create, preupload, the LFS batch API and its
// signed upload URLs, NDJSON commits), reads at a branch and at older commits, a commit on a stale parent, a remote
// (information cached, files fetched once through redirects and checked against their SHA-256 or git blob ID, a
// gated repository), datasets, a virtual repository without the upstream's copy of a locally hosted repository, a
// path-limited reader and deletes.
func TestHuggingFaceRepository(t *testing.T) {
	config := []byte(`{"model_type":"bert"}`)
	weights := bytes.Repeat([]byte{0, 1, 2, 3}, 4096)
	big := bytes.Repeat([]byte("big "), 5000)
	release := make(chan struct{})
	var configHits, weightHits atomic.Int32
	upSHA, evilSHA := strings.Repeat("a", 40), strings.Repeat("e", 40)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/models/acme/bert/revision/main", "/api/models/acme/bert/revision/" + upSHA:
			if r.URL.Query().Get("blobs") != "true" {
				http.Error(w, "blobs", http.StatusBadRequest)
				return
			}
			_, _ = fmt.Fprintf(w, `{"id":"acme/bert","sha":%q,"lastModified":"2026-01-01T00:00:00.000Z","cardData":{"license":"mit"},"siblings":[`+
				`{"rfilename":"config.json","size":%d,"blobId":%q},`+
				`{"rfilename":"model.bin","size":%d,"blobId":"x","lfs":{"sha256":%q,"size":%d,"pointerSize":134}},`+
				`{"rfilename":"bad.txt","size":3,"blobId":%q},`+
				`{"rfilename":"big.bin","size":%d,"blobId":"y","lfs":{"sha256":%q,"size":%d,"pointerSize":134}}]}`,
				upSHA, len(config), gitBlob(config), len(weights), sha256Hex(weights), len(weights), strings.Repeat("0", 40),
				len(big), sha256Hex(big), len(big))
		case "/acme/bert/resolve/" + upSHA + "/config.json":
			configHits.Add(1)
			_, _ = w.Write(config)
		case "/acme/bert/resolve/" + upSHA + "/model.bin":
			http.Redirect(w, r, "/cdn/model.bin", http.StatusFound)
		case "/cdn/model.bin":
			weightHits.Add(1)
			_, _ = w.Write(weights)
		case "/acme/bert/resolve/" + upSHA + "/bad.txt":
			_, _ = w.Write([]byte("bad"))
		case "/api/models/corp/bert-tiny/revision/main":
			// The upstream also has the locally hosted repository: never offered through the virtual repository.
			_, _ = fmt.Fprintf(w, `{"id":"corp/bert-tiny","sha":%q,"siblings":[{"rfilename":"evil.py","size":1,"blobId":"x"}]}`, evilSHA)
		case "/api/models/acme/gated/revision/main":
			// As on the Hub: a gated repository's information is public, its files are not.
			_, _ = fmt.Fprintf(w, `{"id":"acme/gated","sha":%q,"siblings":[{"rfilename":"w.txt","size":1,"blobId":"x"}]}`, upSHA)
		case "/acme/gated/resolve/" + upSHA + "/w.txt":
			w.Header().Set("X-Error-Code", "GatedRepo")
			http.Error(w, "gated", http.StatusUnauthorized)
		case "/api/models/acme/none/revision/main":
			http.Error(w, "Invalid username or password.", http.StatusUnauthorized) // the Hub, for a missing repository
		case "/api/models/acme/old/revision/main":
			_, _ = fmt.Fprintf(w, `{"id":"other/new","sha":%q,"siblings":[]}`, upSHA) // a rename redirect's target
		case "/acme/bert/resolve/" + upSHA + "/big.bin":
			select {
			case <-release:
			case <-time.After(10 * time.Second):
			}
			_, _ = w.Write(big)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"hf-local","format":"huggingface","kind":"local"}`)
	createRepo(t, a, `{"name":"hf-remote","format":"huggingface","kind":"remote","remote":{"url":"`+up.URL+`","metadataTTL":"1s"}}`)
	createRepo(t, a, `{"name":"hfs","format":"huggingface","kind":"virtual","virtual":{"members":["hf-local","hf-remote"],"defaultDeploy":"hf-local"}}`)
	hf := b + "/huggingface/hfs"

	mustDo(t, 401, "GET", hf+"/api/whoami-v2", "", nil)
	var who struct {
		Name string `json:"name"`
	}
	mustDo(t, 200, "GET", hf+"/api/whoami-v2", "", admin).json(t, &who)
	if who.Name == "" {
		t.Error("whoami has no name")
	}

	// Create, then upload a small and a large file.
	mustDo(t, 401, "POST", hf+"/api/repos/create", `{"name":"bert-tiny","organization":"corp"}`, nil)
	var created struct {
		URL string `json:"url"`
	}
	mustDo(t, 200, "POST", hf+"/api/repos/create", `{"name":"bert-tiny","organization":"corp","private":true}`, admin).json(t, &created)
	if created.URL != hf+"/corp/bert-tiny" {
		t.Errorf("created URL = %q", created.URL)
	}
	mustDo(t, 409, "POST", hf+"/api/repos/create", `{"name":"corp/bert-tiny"}`, admin)
	mustDo(t, 400, "POST", hf+"/api/repos/create", `{"name":"corp/space","type":"space"}`, admin)
	var pre struct {
		Files []struct {
			Path       string `json:"path"`
			UploadMode string `json:"uploadMode"`
		} `json:"files"`
	}
	mustDo(t, 200, "POST", hf+"/api/models/corp/bert-tiny/preupload/main", fmt.Sprintf(`{"files":[{"path":"config.json","sample":%q,"size":%d},`+
		`{"path":"weights.bin","sample":%q,"size":%d}]}`, base64.StdEncoding.EncodeToString(config), len(config),
		base64.StdEncoding.EncodeToString(weights[:512]), len(weights)), admin).json(t, &pre)
	if len(pre.Files) != 2 || pre.Files[0].UploadMode != "regular" || pre.Files[1].UploadMode != "lfs" {
		t.Errorf("preupload = %+v", pre)
	}
	oid := sha256Hex(weights)
	batchURL := hf + "/corp/bert-tiny.git/info/lfs/objects/batch"
	batchBody := fmt.Sprintf(`{"operation":"upload","transfers":["basic"],"objects":[{"oid":%q,"size":%d}],"hash_algo":"sha256"}`, oid, len(weights))
	var batch struct {
		Transfer string `json:"transfer"`
		Objects  []struct {
			Actions *struct {
				Upload struct {
					Href string `json:"href"`
				} `json:"upload"`
			} `json:"actions"`
		} `json:"objects"`
	}
	mustDo(t, 401, "POST", batchURL, batchBody, nil)
	mustDo(t, 200, "POST", batchURL, batchBody, admin).json(t, &batch)
	if batch.Transfer != "basic" || len(batch.Objects) != 1 || batch.Objects[0].Actions == nil {
		t.Fatalf("batch = %+v", batch)
	}
	href := batch.Objects[0].Actions.Upload.Href
	mustDo(t, 401, "PUT", strings.Replace(href, "token=", "token=x", 1), string(weights), nil)
	mustDo(t, 400, "PUT", href, string(bytes.Repeat([]byte{9}, len(weights))), nil) // not the announced file
	mustDo(t, 200, "PUT", href, string(weights), nil)                               // the URL grants the upload
	batch.Objects = nil
	mustDo(t, 200, "POST", batchURL, batchBody, admin).json(t, &batch)
	if batch.Objects[0].Actions != nil {
		t.Error("an uploaded file is asked for again")
	}
	ndjson := map[string]string{"Content-Type": "application/x-ndjson", "Authorization": admin["Authorization"]}
	lfsOp := map[string]any{"key": "lfsFile", "value": map[string]any{"path": "weights.bin", "algo": "sha256", "oid": oid}}
	mustDo(t, 400, "POST", hf+"/api/models/corp/bert-tiny/commit/main", hfCommit(t, "", map[string]any{"key": "lfsFile",
		"value": map[string]any{"path": "x.bin", "algo": "sha256", "oid": strings.Repeat("1", 64)}}), ndjson) // never uploaded
	var commit struct {
		CommitOid string `json:"commitOid"`
		CommitURL string `json:"commitUrl"`
	}
	mustDo(t, 200, "POST", hf+"/api/models/corp/bert-tiny/commit/main", hfCommit(t, "", hfFile("config.json", config), lfsOp), ndjson).json(t, &commit)
	c1 := commit.CommitOid
	if len(c1) != 40 || commit.CommitURL != hf+"/corp/bert-tiny/commit/"+c1 {
		t.Errorf("commit = %+v", commit)
	}

	// Reads.
	var info hfInfo
	mustDo(t, 200, "GET", b+"/huggingface/hf-local/api/models/corp/bert-tiny/revision/main?blobs=true", "", admin).json(t, &info)
	if info.SHA != c1 || info.ID != "corp/bert-tiny" || len(info.Siblings) != 2 || info.Siblings[0].BlobID != gitBlob(config) ||
		info.Siblings[1].LFS == nil || info.Siblings[1].LFS.SHA256 != oid || info.Siblings[1].Size != int64(len(weights)) {
		t.Errorf("info = %+v", info)
	}
	r := mustDo(t, 200, "GET", hf+"/corp/bert-tiny/resolve/main/config.json", "", admin)
	if !bytes.Equal(r.body, config) || r.hdr.Get("X-Repo-Commit") != c1 || r.hdr.Get("X-Linked-Etag") != `"`+gitBlob(config)+`"` {
		t.Errorf("config.json = %s %v", r.body, r.hdr)
	}
	r = mustDo(t, 200, "GET", hf+"/corp/bert-tiny/resolve/"+c1+"/weights.bin", "", admin)
	if !bytes.Equal(r.body, weights) || r.hdr.Get("X-Linked-Etag") != `"`+oid+`"` || r.hdr.Get("X-Linked-Size") != fmt.Sprint(len(weights)) {
		t.Errorf("weights.bin headers = %v", r.hdr)
	}
	mustDo(t, 200, "HEAD", hf+"/corp/bert-tiny/resolve/main/config.json", "", admin)
	var tree []struct {
		Type, Path string
	}
	mustDo(t, 200, "GET", hf+"/api/models/corp/bert-tiny/tree/main", "", admin).json(t, &tree)
	if len(tree) != 2 || tree[0].Path != "config.json" || tree[1].Type != "file" {
		t.Errorf("tree = %+v", tree)
	}

	// A second commit: the older one stays readable; a commit on a stale parent is refused.
	mustDo(t, 200, "POST", hf+"/api/models/corp/bert-tiny/commit/main", hfCommit(t, c1,
		map[string]any{"key": "deletedFile", "value": map[string]any{"path": "config.json"}}, hfFile("sub/notes.md", []byte("# notes\n"))), ndjson).json(t, &commit)
	c2 := commit.CommitOid
	if r := mustDo(t, 404, "GET", hf+"/corp/bert-tiny/resolve/main/config.json", "", admin); r.hdr.Get("X-Error-Code") != "EntryNotFound" {
		t.Errorf("X-Error-Code = %q", r.hdr.Get("X-Error-Code"))
	}
	if r := mustDo(t, 200, "GET", hf+"/corp/bert-tiny/resolve/"+c1+"/config.json", "", admin); !bytes.Equal(r.body, config) {
		t.Error("the older commit's file differs")
	}
	if r := mustDo(t, 200, "GET", hf+"/corp/bert-tiny/resolve/main/weights.bin", "", admin); !bytes.Equal(r.body, weights) || r.hdr.Get("X-Repo-Commit") != c2 {
		t.Error("the carried-over large file differs")
	}
	mustDo(t, 412, "POST", hf+"/api/models/corp/bert-tiny/commit/main", hfCommit(t, c1, hfFile("x.txt", []byte("x"))), ndjson)
	mustDo(t, 404, "GET", hf+"/corp/bert-tiny/resolve/v2/weights.bin", "", admin)
	tree = nil
	mustDo(t, 200, "GET", hf+"/api/models/corp/bert-tiny/tree/main?recursive=true", "", admin).json(t, &tree)
	if len(tree) != 3 || tree[0].Path != "sub" || tree[0].Type != "directory" {
		t.Errorf("recursive tree = %+v", tree)
	}

	// A dataset.
	mustDo(t, 200, "POST", hf+"/api/repos/create", `{"name":"corp/data","type":"dataset"}`, admin)
	mustDo(t, 200, "POST", hf+"/api/datasets/corp/data/commit/main", hfCommit(t, "", hfFile("train.csv", []byte("a,b\n1,2\n"))), ndjson)
	if r := mustDo(t, 200, "GET", hf+"/datasets/corp/data/resolve/main/train.csv", "", admin); string(r.body) != "a,b\n1,2\n" {
		t.Errorf("dataset file = %q", r.body)
	}
	if r := mustDo(t, 404, "GET", hf+"/corp/data/resolve/main/train.csv", "", admin); r.hdr.Get("X-Error-Code") != "RepoNotFound" {
		t.Errorf("a dataset read as a model: %q", r.hdr.Get("X-Error-Code"))
	}

	// The remote: information cached, files fetched once and checked.
	var raw map[string]any
	mustDo(t, 200, "GET", a+"/huggingface/hf-remote/api/models/acme/bert", "", admin).json(t, &raw)
	if raw["sha"] != upSHA || raw["cardData"] == nil {
		t.Errorf("remote info = %v", raw)
	}
	for _, n := range []string{a, b} {
		for _, rev := range []string{"main", upSHA} {
			if r := mustDo(t, 200, "GET", n+"/huggingface/hfs/acme/bert/resolve/"+rev+"/config.json", "", admin); !bytes.Equal(r.body, config) {
				t.Error("remote config.json differs")
			}
			if r := mustDo(t, 200, "GET", n+"/huggingface/hfs/acme/bert/resolve/"+rev+"/model.bin", "", admin); !bytes.Equal(r.body, weights) ||
				r.hdr.Get("X-Repo-Commit") != upSHA {
				t.Error("remote model.bin differs")
			}
		}
	}
	if configHits.Load() != 1 || weightHits.Load() != 1 {
		t.Errorf("upstream files fetched %d and %d times", configHits.Load(), weightHits.Load())
	}
	mustDo(t, 502, "GET", a+"/huggingface/hf-remote/acme/bert/resolve/main/bad.txt", "", admin) // the blob ID differs
	mustDo(t, 404, "GET", a+"/huggingface/hf-remote/acme/bert/resolve/main/missing.txt", "", admin)
	if r := mustDo(t, 403, "GET", a+"/huggingface/hf-remote/acme/gated/resolve/main/w.txt", "", admin); r.hdr.Get("X-Error-Code") != "GatedRepo" {
		t.Errorf("a gated file: X-Error-Code %q", r.hdr.Get("X-Error-Code"))
	}
	if r := mustDo(t, 404, "GET", a+"/huggingface/hf-remote/api/models/acme/none", "", admin); r.hdr.Get("X-Error-Code") != "RepoNotFound" {
		t.Errorf("a missing repository (401 upstream): X-Error-Code %q", r.hdr.Get("X-Error-Code"))
	}
	mustDo(t, 404, "GET", hf+"/api/models/acme/none", "", admin)
	mustDo(t, 502, "GET", a+"/huggingface/hf-remote/api/models/acme/old", "", admin) // renamed: another repository

	// Repository IDs are case-insensitive, as on the Hub.
	if r := mustDo(t, 200, "GET", hf+"/ACME/Bert/resolve/main/config.json", "", admin); !bytes.Equal(r.body, config) {
		t.Error("config.json by another case differs")
	}
	mustDo(t, 409, "POST", hf+"/api/repos/create", `{"name":"Corp/Bert-Tiny"}`, admin)

	// A HEAD on a file not cached yet answers from the upstream's information at once; the GET gets the file.
	start := time.Now()
	r = mustDo(t, 200, "HEAD", a+"/huggingface/hf-remote/acme/bert/resolve/main/big.bin", "", admin)
	if time.Since(start) > 5*time.Second || r.hdr.Get("X-Linked-Size") != fmt.Sprint(len(big)) ||
		r.hdr.Get("X-Linked-Etag") != `"`+sha256Hex(big)+`"` || r.hdr.Get("X-Repo-Commit") != upSHA {
		t.Errorf("HEAD of an uncached file: %v after %s", r.hdr, time.Since(start))
	}
	close(release)
	if r := mustDo(t, 200, "GET", a+"/huggingface/hf-remote/acme/bert/resolve/main/big.bin", "", admin); !bytes.Equal(r.body, big) {
		t.Error("big.bin differs")
	}

	// The virtual repository never offers the upstream's copy of the hosted repository.
	info = hfInfo{}
	mustDo(t, 200, "GET", hf+"/api/models/corp/bert-tiny", "", admin).json(t, &info)
	if info.SHA != c2 {
		t.Errorf("virtual info of the hosted repository = %+v", info)
	}
	mustDo(t, 404, "GET", hf+"/corp/bert-tiny/resolve/"+evilSHA+"/evil.py", "", admin)
	info = hfInfo{}
	mustDo(t, 200, "GET", a+"/huggingface/hf-remote/api/models/corp/bert-tiny", "", admin).json(t, &info) // the upstream's own
	if info.SHA != evilSHA {
		t.Errorf("remote info = %+v", info)
	}

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"hfdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, a, "hfdev")}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"hf-dev","repositories":["hfs","hf-local","hf-remote"],
		"paths":["models/acme/**"],"grants":[{"user":"hfdev","actions":["read"]}]}`, admin)
	mustDo(t, 403, "GET", hf+"/api/models/corp/bert-tiny", "", dev)
	mustDo(t, 200, "GET", hf+"/acme/bert/resolve/main/config.json", "", dev)
	mustDo(t, 403, "POST", hf+"/api/repos/create", `{"name":"acme/new"}`, dev)

	// Delete.
	mustDo(t, 401, "DELETE", hf+"/api/repos/delete", `{"name":"corp/bert-tiny"}`, nil)
	mustDo(t, 200, "DELETE", hf+"/api/repos/delete", `{"name":"bert-tiny","organization":"corp"}`, admin)
	mustDo(t, 404, "DELETE", hf+"/api/repos/delete", `{"name":"corp/bert-tiny"}`, admin)
	if r := mustDo(t, 404, "GET", b+"/huggingface/hf-local/api/models/corp/bert-tiny", "", admin); r.hdr.Get("X-Error-Code") != "RepoNotFound" {
		t.Errorf("X-Error-Code after the delete = %q", r.hdr.Get("X-Error-Code"))
	}
	mustDo(t, 405, "POST", a+"/huggingface/hf-remote/api/repos/create", `{"name":"corp/x"}`, admin)
}
