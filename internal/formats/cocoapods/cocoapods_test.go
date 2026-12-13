// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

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
		// An owner or name GitHub cannot have: once unescaped it made a link url.Parse rejects (found by FuzzPodspec).
		{`{"source":{"git":"https://github.com/%0000000000/000","Commit":"00"}}`, ""},
		{`{"source":{"git":"https://github.com/example-org/a%20b.git","tag":"1.0.0"}}`, ""},
		{`{"source":{"git":"https://github.com/../Lib.git","tag":"1.0.0"}}`, ""},
		{`{"source":{"git":"https://github.com/example-org/..","tag":"1.0.0"}}`, ""},
		{`{"source":{"git":"https://github.com/example-org/.git","tag":"1.0.0"}}`, ""},
		{`{"source":{"git":"https://github.com/example-org/Lib.swift_2-x.git","tag":"v1.0"}}`,
			"https://codeload.github.com/example-org/Lib.swift_2-x/tar.gz/v1.0"},
	} {
		got, ok := githubSource([]byte(c.spec))
		if got != c.want || ok != (c.want != "") {
			t.Errorf("githubSource(%s) = %q, %v; want %q", c.spec, got, ok, c.want)
		}
	}
}

func TestChecks(t *testing.T) {
	if err := checkShard("da2")([]byte("Alamofire/5.9.1/5.10.0\n")); err != nil {
		t.Errorf("checkShard = %v", err)
	}
	if err := checkShard(shard("ID.me WebVerify"))([]byte("ID.me WebVerify/2.0.0\n")); err != nil {
		t.Errorf("checkShard(a name with a space, as the trunk has) = %v", err)
	}
	for _, b := range []string{"", "\n", "Forbidden", "AFNetworking/4.0.1\n", "Alamofire/5.9.1\nAFNetworking/4.0.1\n",
		"Alamofire/\n", "<html>maintenance</html>"} {
		if checkShard("da2")([]byte(b)) == nil {
			t.Errorf("checkShard accepted %q", b)
		}
	}
	if err := checkAllPods([]byte("!ProtoCompiler\nAlamofire\nAFNetworking\nID.me WebVerify\n")); err != nil {
		t.Errorf("checkAllPods = %v", err)
	}
	for _, b := range []string{"", "Alamofire/5.9.1\n", "<html></html>"} {
		if checkAllPods([]byte(b)) == nil {
			t.Errorf("checkAllPods accepted %q", b)
		}
	}
	for _, b := range []string{"", "Specs/0/0/4/AFCategory/0.1.0/AFCategory.podspec.json\n",
		"Specs/1/8/e/MailCore2/0.4.7/mailcore2.podspec.json\nSpecs/e/5/f/ID.me WebVerify/2.0.0/ID.me WebVerify.podspec.json\n"} {
		if err := checkDeprecated([]byte(b)); err != nil {
			t.Errorf("checkDeprecated(%q) = %v", b, err)
		}
	}
	for _, b := range []string{"Forbidden", "Specs/AFCategory.podspec.json\n", "Alamofire\n"} {
		if checkDeprecated([]byte(b)) == nil {
			t.Errorf("checkDeprecated accepted %q", b)
		}
	}
	if !hasLine([]byte("a\nb \nc"), "b") || hasLine([]byte("ab\n"), "b") {
		t.Error("hasLine")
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

func TestSourceOf(t *testing.T) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://cdn.cocoapods.org/"}}
	own := &repo.Repository{Remote: &repo.RemoteConfig{URL: "http://pods.example.org/", FileHosts: []string{"files.example.org"}}}
	for _, c := range []struct {
		rp                    *repo.Repository
		spec                  string
		file, link            string
		hostAllowed, upstream bool
	}{
		{rp, `{"source":{"git":"https://github.com/example-org/Lib.git","tag":"1.0.0"}}`, "Lib-1.0.0.tar.gz",
			"https://codeload.github.com/example-org/Lib/tar.gz/1.0.0", true, false},
		{own, `{"source":{"git":"https://github.com/example-org/Lib.git","tag":"1.0.0"}}`, "Lib-1.0.0.tar.gz",
			"https://codeload.github.com/example-org/Lib/tar.gz/1.0.0", false, false}, // codeload not in fileHosts
		{own, `{"source":{"http":"https://files.example.org/lib.zip","sha256":"ab"}}`, "Lib-1.0.0.zip",
			"https://files.example.org/lib.zip", true, false},
		{own, `{"source":{"http":"https://pods.example.org/lib.tgz"}}`, "Lib-1.0.0.tar.gz",
			"http://pods.example.org/lib.tgz", true, true}, // the upstream's own host, at its scheme
		{own, `{"source":{"http":"https://files.example.org/download?id=1","type":"zip"}}`, "Lib-1.0.0.zip",
			"https://files.example.org/download?id=1", true, false},
		{own, `{"source":{"http":"https://other.example.org/lib.zip"}}`, "Lib-1.0.0.zip", "https://other.example.org/lib.zip", false, false},
		{own, `{"source":{"http":"http://files.example.org/lib.zip"}}`, "", "", false, false}, // plain http to another host
		{own, `{"source":{"http":"https://files.example.org/lib.zip","headers":["X: y"]}}`, "", "", false, false},
		{own, `{"source":{"http":"https://files.example.org/lib.dmg"}}`, "", "", false, false},
		{own, `{"source":{"svn":"https://files.example.org/lib"}}`, "", "", false, false},
		// Found by FuzzPodspec: it panicked on a GitHub source whose link does not parse; the client fetches it.
		{rp, `{"source":{"git":"https://github.com/%0000000000/000","Commit":"00"}}`, "", "", false, false},
	} {
		src, ok := sourceOf(c.rp, "Lib", "1.0.0", []byte(c.spec))
		if ok != (c.file != "") || src.file != c.file || src.link != c.link || src.hostAllowed != c.hostAllowed || src.upstreamHost != c.upstream {
			t.Errorf("sourceOf(%s) = %+v, %v", c.spec, src, ok)
		}
	}
	src, _ := sourceOf(own, "Lib", "1.0.0", []byte(`{"source":{"http":"https://files.example.org/lib.zip","sha256":"AB","flatten":true}}`))
	if src.sha256 != "ab" || string(src.keep["flatten"]) != "true" || string(src.keep["sha256"]) != `"AB"` {
		t.Errorf("sourceOf kept %+v", src)
	}
}
