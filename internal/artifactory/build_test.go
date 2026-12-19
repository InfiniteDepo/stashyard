// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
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
