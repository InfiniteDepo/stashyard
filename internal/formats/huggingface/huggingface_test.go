// SPDX-License-Identifier: Apache-2.0

package huggingface

import (
	"strings"
	"testing"
	"time"
)

func TestSplitID(t *testing.T) {
	for _, tc := range []struct {
		path, id, rest string
		ok             bool
	}{
		{"acme/bert/resolve/main/config.json", "acme/bert", "resolve/main/config.json", true},
		{"gpt2/resolve/main/config.json", "gpt2", "resolve/main/config.json", true},
		{"acme/bert", "acme/bert", "", true},
		{"acme/bert/revision/main", "acme/bert", "revision/main", true},
		{"a/b/c", "", "", false},
		{"../x/resolve/main/f", "", "", false},
		{"acme/x.git/resolve/main/f", "", "", false},
	} {
		id, rest, ok := splitID(strings.Split(tc.path, "/"), "resolve", "revision")
		if ok != tc.ok || strings.Join(id, "/") != tc.id || strings.Join(rest, "/") != tc.rest {
			t.Errorf("splitID(%q) = %v, %v, %v", tc.path, id, rest, ok)
		}
	}
}

func TestValidFile(t *testing.T) {
	for p, want := range map[string]bool{
		"config.json": true, "sub/dir/model.safetensors": true, ".gitattributes": true,
		"": false, "/abs": false, "a//b": false, "a/../b": false, "a/./b": false, ".git/config": false, "dir/": false, "a\\b": false,
	} {
		if validFile(p) != want {
			t.Errorf("validFile(%q) = %v", p, !want)
		}
	}
}

func TestGitBlobID(t *testing.T) {
	// git hash-object of "hello\n"
	if got := gitBlobID([]byte("hello\n")); got != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Errorf("gitBlobID = %s", got)
	}
	if !strings.HasPrefix(lfsPointer(strings.Repeat("a", 64), 5), "version https://git-lfs.github.com/spec/v1\noid sha256:aaaa") {
		t.Error("lfsPointer")
	}
}

func TestCommitID(t *testing.T) {
	s := &snapshot{Parent: "p", Summary: "s", Author: "a", Date: time.Unix(1, 0).UTC(), Files: []fileEntry{{Path: "x", Size: 1, BlobID: "b"}}}
	c := commitID(s)
	if !commitRE.MatchString(c) || commitID(s) != c {
		t.Errorf("commitID = %q", c)
	}
	s.Files[0].Size = 2
	if commitID(s) == c {
		t.Error("commitID ignores the files")
	}
}

func TestRepoRequestTarget(t *testing.T) {
	str := func(s string) *string { return &s }
	for _, tc := range []struct {
		q    repoRequest
		want hfRepo
		ok   bool
	}{
		{repoRequest{Name: "bert", Organization: str("corp")}, hfRepo{"models", "corp/bert"}, true},
		{repoRequest{Name: "bert"}, hfRepo{"models", "dev/bert"}, true},
		{repoRequest{Name: "corp/data", Type: str("dataset")}, hfRepo{"datasets", "corp/data"}, true},
		{repoRequest{Name: "corp/app", Type: str("space")}, hfRepo{}, false},
		{repoRequest{Name: "a/b/c"}, hfRepo{}, false},
	} {
		got, err := tc.q.target("dev")
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("target(%+v) = %+v, %v", tc.q, got, err)
		}
	}
}
