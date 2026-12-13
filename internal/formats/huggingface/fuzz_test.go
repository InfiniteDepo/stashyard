// SPDX-License-Identifier: Apache-2.0

package huggingface

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

// FuzzParseInfo reads an upstream's repository information (/api/models/<id>/revision/<rev>?blobs=true).
func FuzzParseInfo(f *testing.F) {
	info := `{"id":"acme/bert","sha":"` + strings.Repeat("a", 40) + `","lastModified":"2026-01-02T03:04:05.000Z","siblings":[` +
		`{"rfilename":"config.json","size":10,"blobId":"` + strings.Repeat("b", 40) + `"},` +
		`{"rfilename":"model.safetensors","size":1000,"blobId":"` + strings.Repeat("c", 40) + `","lfs":{"sha256":"` +
		strings.Repeat("d", 64) + `","size":1000}},{"rfilename":"../evil","size":1}]}`
	if d, err := parseInfo([]byte(info)); err != nil || len(d.Siblings) != 3 {
		f.Fatalf("the seed information does not parse: %v", err)
	}
	f.Add([]byte(info))
	f.Add([]byte(`{"sha":"` + strings.Repeat("0", 40) + `","siblings":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := parseInfo(b)
		if err != nil {
			return
		}
		if !commitRE.MatchString(d.SHA) || d.Siblings == nil {
			t.Errorf("parseInfo accepted %+v", d)
		}
		for _, s := range d.Siblings {
			if validFile(s.RFilename) {
				_ = escapePath(s.RFilename)
			}
		}
	})
}

// FuzzSplitID reads the repository and the rest of a request path, as ServeHTTP does.
func FuzzSplitID(f *testing.F) {
	for _, p := range []string{"acme/bert/resolve/main/config.json", "gpt2/resolve/main/config.json", "acme/bert",
		"acme/bert/revision/main", "a/b/c", "../x/resolve/main/f", "acme/x.git/resolve/main/f", "acme/bert/tree/main/sub/dir"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		id, rest, ok := splitID(strings.Split(p, "/"), "resolve", "revision", "tree", "commit", "preupload", "info")
		if !ok {
			return
		}
		x := newRepo("models", strings.Join(id, "/"))
		if !validID(id) || strings.Contains(x.prefix(), "..") {
			t.Errorf("splitID(%q) = %q", p, id)
		}
		if len(rest) > 2 {
			if f := strings.Join(rest[2:], "/"); validFile(f) {
				_ = x.filePath(strings.Repeat("a", 40), f)
				_ = escapePath(f)
			}
		}
	})
}

// FuzzRepoRequest reads the body of /api/repos/create and /api/repos/delete.
func FuzzRepoRequest(f *testing.F) {
	for _, s := range []string{`{"name":"bert","organization":"corp","private":true}`, `{"name":"bert"}`,
		`{"name":"corp/data","type":"dataset"}`, `{"name":"corp/app","type":"space"}`, `{"name":"a/b/c"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var q repoRequest
		if json.NewDecoder(bytes.NewReader(b)).Decode(&q) != nil {
			return
		}
		x, err := q.target("dev")
		if err == nil && (strings.Count(x.id, "/") != 1 || strings.Contains(x.id, "..") || (x.kind != "models" && x.kind != "datasets")) {
			t.Errorf("target(%s) = %+v", b, x)
		}
	})
}

// FuzzCommitOp reads a line of huggingface_hub's NDJSON commit, as commit does.
func FuzzCommitOp(f *testing.F) {
	for _, s := range []string{`{"key":"header","value":{"summary":"s","description":"d","parentCommit":"` + strings.Repeat("a", 40) + `"}}`,
		`{"key":"file","value":{"path":"config.json","content":"` + base64.StdEncoding.EncodeToString([]byte("{}\n")) + `","encoding":"base64"}}`,
		`{"key":"lfsFile","value":{"path":"model.bin","algo":"sha256","oid":"` + strings.Repeat("d", 64) + `"}}`,
		`{"key":"deletedFile","value":{"path":"old.txt"}}`, `{"key":"deletedFolder","value":{"path":"dir/"}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var op commitOp
		if json.Unmarshal(b, &op) != nil {
			return
		}
		p := op.Value.Path
		if op.Key != "header" && op.Key != "deletedFolder" && !validFile(p) {
			return
		}
		switch op.Key {
		case "file":
			if c, err := base64.StdEncoding.DecodeString(op.Value.Content); err == nil {
				if id := gitBlobID(c); !commitRE.MatchString(id) {
					t.Errorf("gitBlobID = %q", id)
				}
			}
		case "lfsFile":
			if oidRE.MatchString(op.Value.OID) {
				_ = lfsPointer(op.Value.OID, int64(len(b)))
			}
		case "deletedFolder":
			_ = validFile(strings.TrimSuffix(p, "/"))
		}
	})
}
