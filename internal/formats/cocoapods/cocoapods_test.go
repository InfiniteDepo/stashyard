// SPDX-License-Identifier: Apache-2.0

package cocoapods

import "testing"

func TestShard(t *testing.T) {
	if got := shard("Alamofire"); got != "da2" { // as cdn.cocoapods.org shards it
		t.Errorf("shard = %q", got)
	}
}

func TestGithubSource(t *testing.T) {
	for _, c := range []struct {
		spec, want string
	}{
		{`{"source":{"git":"https://github.com/example-org/Lib.git","tag":"1.0.0"}}`, "https://codeload.github.com/example-org/Lib/tar.gz/1.0.0"},
		{`{"source":{"git":"https://github.com/example-org/Lib","commit":"abc123"}}`, "https://codeload.github.com/example-org/Lib/tar.gz/abc123"},
		{`{"source":{"git":"https://github.com/example-org/Lib.git","tag":"1.0.0","submodules":true}}`, ""},
		{`{"source":{"git":"https://github.com/example-org/Lib.git","branch":"main"}}`, ""},
		{`{"source":{"git":"https://gitlab.example.org/example-org/Lib.git","tag":"1.0.0"}}`, ""},
		{`{"source":{"git":"http://github.com/example-org/Lib.git","tag":"1.0.0"}}`, ""},
		{`{"source":{"git":"https://github.com/example-org/Lib.git","tag":"a/b"}}`, ""},
		{`{"source":{"http":"https://files.example.org/lib.zip"}}`, ""},
	} {
		got, ok := githubSource([]byte(c.spec))
		if got != c.want || ok != (c.want != "") {
			t.Errorf("githubSource(%s) = %q, %v; want %q", c.spec, got, ok, c.want)
		}
	}
}

func TestChecks(t *testing.T) {
	if err := checkList([]byte("Alamofire/5.9.1/5.10.0\nAFNetworking/4.0.1\n")); err != nil {
		t.Errorf("checkList(shard) = %v", err)
	}
	if err := checkList([]byte("Specs/0/0/4/AFCategory/0.1.0/AFCategory.podspec.json\n")); err != nil {
		t.Errorf("checkList(deprecated) = %v", err)
	}
	if err := checkList([]byte("<html>maintenance</html>")); err == nil {
		t.Error("checkList accepted an HTML page")
	}
	if err := checkPodspec([]byte(`{"name":"Lib","version":"1.0.0"}`), "Lib", "1.0.0"); err != nil {
		t.Errorf("checkPodspec = %v", err)
	}
	for _, s := range []string{`{"name":"Lib","version":"2.0.0"}`, `{"name":"Other","version":"1.0.0"}`, `[]`, `not json`} {
		if checkPodspec([]byte(s), "Lib", "1.0.0") == nil {
			t.Errorf("checkPodspec accepted %s", s)
		}
	}
	for v, ok := range map[string]bool{"1.0.0": true, "5.0": true, "2.0.0-beta.1": true, "1": true, "latest": false, "1..0": false, "v1.0": false} {
		if versionRE.MatchString(v) != ok {
			t.Errorf("versionRE(%q) = %v", v, !ok)
		}
	}
}
