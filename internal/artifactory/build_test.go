// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestToNative(t *testing.T) {
	sha := strings.Repeat("AB", 32)
	var bi BuildInfo
	err := json.Unmarshal([]byte(`{"name":"app","number":"7","started":"2026-12-18T10:00:00Z","durationMillis":1500,
		"vcsRevision":"old","vcsUrl":"https://old.example.org","vcs":[{"branch":"main"}],
		"modules":[{"id":"a","artifacts":[{"name":"x.bin","originalDeploymentRepo":"r","sha256":"`+sha+`"},
			{"name":"x.bin","path":"x.bin","originalDeploymentRepo":"r","sha256":"`+sha+`"},
			{"name":"y.bin","path":"/d/y.bin","originalDeploymentRepo":"r"}],
		"dependencies":[{"id":"x.bin","repository":"up","sha256":"`+sha+`"},{"id":"z"},
			{"id":"s","sha1":"`+strings.Repeat("CD", 20)+`"},{"id":"bad","sha1":"xyz"}]}]}`), &bi)
	if err != nil {
		t.Fatal(err)
	}
	nb, bySHA1, err := toNative(&bi)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.ToLower(sha)
	start := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	if !nb.Close || nb.VCSRevision != "old" || nb.VCSURL != "https://old.example.org" || !nb.StartedAt.Equal(start) ||
		!nb.FinishedAt.Equal(start.Add(1500*time.Millisecond)) {
		t.Errorf("build = %+v", nb)
	}
	if len(bySHA1) != 1 || len(bySHA1[strings.Repeat("cd", 20)]) != 1 || bySHA1[strings.Repeat("cd", 20)][0].Path != "s" {
		t.Errorf("by sha1 = %+v", bySHA1)
	}
	// The path falls back to the name, a leading slash goes, duplicates are recorded once, and a dependency without a
	// sha256 is set apart by its sha1, or left out without a valid one.
	want := []nativeItem{{"r", "x.bin", digest}, {"r", "d/y.bin", ""}}
	if len(nb.Artifacts) != 2 || nb.Artifacts[0] != want[0] || nb.Artifacts[1] != want[1] {
		t.Errorf("artifacts = %+v", nb.Artifacts)
	}
	if len(nb.Dependencies) != 1 || nb.Dependencies[0] != (nativeItem{"up", "x.bin", digest}) {
		t.Errorf("dependencies = %+v", nb.Dependencies)
	}

	for _, body := range []string{
		`{"name":"a","number":"1","started":"18/12/2026"}`,
		`{"name":"a","number":"1","modules":[{"id":"m","artifacts":[{"name":"x"}]}]}`,
	} {
		var bi BuildInfo
		if err := json.Unmarshal([]byte(body), &bi); err != nil {
			t.Fatal(err)
		}
		if _, _, err := toNative(&bi); err == nil {
			t.Errorf("%s: no error", body)
		}
	}
}

// TestToNativeBounds: more artifacts or dependencies than a build holds are refused before any of them is looked up;
// dependencies with a sha256 and those with a sha1 only count together.
func TestToNativeBounds(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	module := func(arts, withSHA256, withSHA1 int) string {
		var a, d []string
		for i := range arts {
			a = append(a, fmt.Sprintf(`{"path":"f%d","originalDeploymentRepo":"r","sha256":%q}`, i, sha))
		}
		for i := range withSHA256 {
			d = append(d, fmt.Sprintf(`{"id":"d%d","sha256":%q}`, i, sha))
		}
		for i := range withSHA1 {
			d = append(d, fmt.Sprintf(`{"id":"s%d","sha1":%q}`, i, strings.Repeat("cd", 20)))
		}
		return `{"id":"m","artifacts":[` + strings.Join(a, ",") + `],"dependencies":[` + strings.Join(d, ",") + `]}`
	}
	for _, c := range []struct {
		modules []string
		ok      bool
	}{
		{[]string{module(builds.MaxArtifacts, 0, 0)}, true},
		{[]string{module(builds.MaxArtifacts/2, 0, 0), module(builds.MaxArtifacts/2+1, 0, 0)}, false},
		{[]string{module(1, builds.MaxDependencies/2, builds.MaxDependencies/2)}, true},
		{[]string{module(1, builds.MaxDependencies/2, 0), module(0, 0, builds.MaxDependencies/2+1)}, false},
	} {
		var bi BuildInfo
		if err := json.Unmarshal([]byte(`{"name":"a","number":"1","modules":[`+strings.Join(c.modules, ",")+`]}`), &bi); err != nil {
			t.Fatal(err)
		}
		if _, _, err := toNative(&bi); (err == nil) != c.ok {
			t.Errorf("%d modules: err = %v, want ok %v", len(c.modules), err, c.ok)
		}
	}
}

func TestWebURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://git.example.org/org/app.git":   "https://git.example.org/org/app.git",
		"http://git.example.org/app":            "http://git.example.org/app",
		"git@github.com:org/app.git":            "https://github.com/org/app.git",
		"ssh://git@gitlab.example.org:2222/a/b": "https://gitlab.example.org/a/b",
		"git+ssh://git@host.example.org/a.git":  "https://host.example.org/a.git",
		"":                                      "",
		"/srv/git/app.git":                      "",
		"file:///srv/git/app.git":               "",
		"git@host:":                             "",
		"git@host:/abs/path":                    "",
		"git@ho st:org/app":                     "",
		"user@host/evil:org/app":                "",
		"https://ci-token:secret@git.example.org/org/app.git": "https://git.example.org/org/app.git",
		"http://tok@h.example.org/a":                          "http://h.example.org/a",
	} {
		if got := webURL(in); got != want {
			t.Errorf("webURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCIURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://ci.example.org/runs/7":                  "https://ci.example.org/runs/7",
		"https://u:p@ci.example.org/runs/7?token=x#frag": "https://ci.example.org/runs/7",
		"http://ci.example.org/job/app/42/?":             "http://ci.example.org/job/app/42/",
		"":                                               "",
		"ftp://ci.example.org/x":                         "ftp://ci.example.org/x",
	} {
		if got := ciURL(in); got != want {
			t.Errorf("ciURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestResolveSHA1Steps: a sha1 found nowhere and one found only in a repository the caller may not read take the same
// steps (the readable repositories, one query scoped to them), and neither adds a dependency.
func TestResolveSHA1Steps(t *testing.T) {
	repos := []*repo.Repository{
		{ID: 1, Name: "secret", Kind: repo.Local, Format: "generic"},
		{ID: 2, Name: "open", Kind: repo.Local, Format: "generic"},
	}
	hiddenSHA1, openSHA1, missingSHA1 := strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("3", 40)
	stored := []*artifact.Artifact{
		{ID: 10, RepositoryID: 1, Path: "s.bin", Digest: "sha256:" + strings.Repeat("a", 64), SHA1: hiddenSHA1},
		{ID: 11, RepositoryID: 2, Path: "o.bin", Digest: "sha256:" + strings.Repeat("b", 64), SHA1: openSHA1},
	}
	var steps []string
	h := New(Options{})
	h.list = func(context.Context) ([]*repo.Repository, error) {
		steps = append(steps, "list")
		return repos, nil
	}
	h.allowed = func(_ context.Context, _ *auth.Principal, rp *repo.Repository, _ string, _ auth.Action) (bool, error) {
		steps = append(steps, "allowed")
		return rp.Name == "open", nil
	}
	h.bySHA1 = func(_ context.Context, sha1s []string, ids []int64, _ int) ([]*artifact.Artifact, error) {
		steps = append(steps, "bySHA1")
		var out []*artifact.Artifact
		for _, a := range stored {
			if slices.Contains(sha1s, a.SHA1) && slices.Contains(ids, a.RepositoryID) {
				out = append(out, a)
			}
		}
		return out, nil
	}
	p := &auth.Principal{User: &iam.User{Username: "dana"}}
	trace := func(sha1 string) (string, []nativeItem) {
		steps = nil
		nb := &nativeBuild{}
		err := h.resolveSHA1(httptest.NewRequest(http.MethodPut, "/", nil), p, nb,
			map[string][]nativeItem{sha1: {{Path: "dep"}}})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(steps, ","), nb.Dependencies
	}
	hs, hdeps := trace(hiddenSHA1)
	ms, mdeps := trace(missingSHA1)
	if hs != ms || len(hdeps) != 0 || len(mdeps) != 0 {
		t.Errorf("hidden: %q %v; missing: %q %v; want the same steps and no dependency", hs, hdeps, ms, mdeps)
	}
	if _, deps := trace(openSHA1); len(deps) != 1 || deps[0].Digest != stored[1].Digest {
		t.Errorf("readable = %v", deps)
	}
}
