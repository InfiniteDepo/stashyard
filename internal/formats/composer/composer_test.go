// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"testing"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, c := range files {
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(c))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReadComposerJSON(t *testing.T) {
	for _, files := range []map[string]string{
		{"composer.json": `{"name":"acme/hello"}`, "src/Hello.php": "<?php"},
		{"acme-hello-abc123/composer.json": `{"name":"acme/hello"}`, "acme-hello-abc123/src/Hello.php": "<?php"},
	} {
		b := zipOf(t, files)
		doc, err := readComposerJSON(bytes.NewReader(b), int64(len(b)))
		if err != nil || str(doc, "name") != "acme/hello" {
			t.Errorf("readComposerJSON(%v) = %v, %v", files, doc, err)
		}
	}
	for _, files := range []map[string]string{
		{"a/b/composer.json": `{"name":"acme/hello"}`},
		{"composer.json": `not json`},
	} {
		b := zipOf(t, files)
		if _, err := readComposerJSON(bytes.NewReader(b), int64(len(b))); err == nil {
			t.Errorf("readComposerJSON(%v) succeeded", files)
		}
	}
	if _, err := readComposerJSON(bytes.NewReader([]byte("nope")), 4); err == nil {
		t.Error("readComposerJSON read a non-zip")
	}
}

func TestVersionsMinified(t *testing.T) {
	doc := `{"minified":"composer/2.0","packages":{"acme/lib":[
		{"name":"acme/lib","version":"2.0.0","description":"d","require":{"php":">=8"},"dist":{"type":"zip","url":"https://x/2.zip"}},
		{"version":"1.0.0","require":"__unset","dist":{"type":"zip","url":"https://x/1.zip"}},
		{"version":"0.9.0","description":"old"}]}}`
	vs, err := versions([]byte(doc), "acme/lib")
	if err != nil || len(vs) != 3 {
		t.Fatalf("versions = %v, %v", vs, err)
	}
	if str(vs[1], "name") != "acme/lib" || str(vs[1], "description") != "d" || vs[1]["require"] != nil {
		t.Errorf("second version = %v", vs[1])
	}
	if d, ok := distOf(vs[2]); !ok || d.URL != "https://x/1.zip" || str(vs[2], "description") != "old" {
		t.Errorf("third version = %v", vs[2])
	}
	plain := `{"packages":{"acme/lib":[{"name":"acme/lib","version":"1.0.0"},{"name":"acme/lib","version":"0.1.0"}]}}`
	if vs, err := versions([]byte(plain), "acme/lib"); err != nil || len(vs) != 2 || str(vs[1], "version") != "0.1.0" {
		t.Errorf("plain versions = %v, %v", vs, err)
	}
}

func TestDistKeyAndDev(t *testing.T) {
	if k := distKey(dist{URL: "https://api.github.com/repos/a/b/zipball/0123abcd", Reference: "0123abcd"}); k != "0123abcd" {
		t.Errorf("distKey with a reference = %q", k)
	}
	k := distKey(dist{URL: "https://example.org/a b.zip", Reference: "not a ref/"})
	if !keyRE.MatchString(k) || len(k) != 32 {
		t.Errorf("distKey without a usable reference = %q", k)
	}
	for v, dev := range map[string]bool{"1.0.0": false, "dev-main": true, "2.x-dev": true, "1.0.x-dev": true, "v1.2.3-beta1": false} {
		if isDev(v) != dev {
			t.Errorf("isDev(%q) = %v", v, !dev)
		}
	}
}

func TestConstraint(t *testing.T) {
	for _, c := range []struct {
		aff  string
		want string
	}{
		{`{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}`, "<1.2.3"},
		{`{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"1.2"},{"introduced":"2.0"},{"last_affected":"2.1"}]}]}`, ">=1.0,<1.2|>=2.0,<=2.1"},
		{`{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.0"}]}]}`, ">=3.0"},
		{`{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}`, "*"},
		{`{"versions":["1.0.0","1.0.1"]}`, "1.0.0|1.0.1"},
		{`{"ranges":[{"type":"GIT","events":[{"introduced":"abc"}]}]}`, ""},
	} {
		var a vuln.Affected
		if err := json.Unmarshal([]byte(c.aff), &a); err != nil {
			t.Fatal(err)
		}
		if got := constraint(a); got != c.want {
			t.Errorf("constraint(%s) = %q, want %q", c.aff, got, c.want)
		}
	}
}
