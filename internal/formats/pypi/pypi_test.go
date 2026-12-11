// SPDX-License-Identifier: Apache-2.0

package pypi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNormalizeAndVersionOf(t *testing.T) {
	for in, want := range map[string]string{"My_Lib": "my-lib", "zope.interface": "zope-interface", "a--b__c": "a-b-c"} {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q", in, got)
		}
	}
	for _, tc := range []struct{ project, file, version string }{
		{"requests", "requests-2.31.0-py3-none-any.whl", "2.31.0"},
		{"my-lib", "my_lib-1.0.tar.gz", "1.0"},
		{"python-dateutil", "python-dateutil-2.8.2.tar.gz", "2.8.2"},
		{"python-dateutil", "python_dateutil-2.8.2-py2.py3-none-any.whl", "2.8.2"},
		{"numpy", "numpy-2.0.0rc1-cp312-cp312-manylinux_2_17_x86_64.whl", "2.0.0rc1"},
		{"foo", "foo-1.0.zip", "1.0"},
		{"foo", "foo-1.0-py3.8.egg", "1.0"},
	} {
		if v, ok := versionOf(tc.project, tc.file); !ok || v != tc.version {
			t.Errorf("versionOf(%s, %s) = %q, %v", tc.project, tc.file, v, ok)
		}
	}
	for _, f := range []string{"bar-1.0.tar.gz", "foo.tar.gz", "foo-1.0.exe"} {
		if v, ok := versionOf("foo", f); ok {
			t.Errorf("versionOf(foo, %s) = %q", f, v)
		}
	}
}

func TestWantsJSON(t *testing.T) {
	for accept, want := range map[string]bool{
		"":          false,
		"text/html": false,
		"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01": true,
		"application/vnd.pypi.simple.v1+json;q=0.1, text/html":                                             false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header.Set("Accept", accept)
		if wantsJSON(r) != want {
			t.Errorf("wantsJSON(%q) = %v", accept, !want)
		}
	}
}

func TestParseHTMLPage(t *testing.T) {
	page := `<html><body>
<a href="../../packages/ab/foo-1.0.tar.gz#sha256=` + "aa00000000000000000000000000000000000000000000000000000000000000" + `" data-requires-python="&gt;=3.8">foo-1.0.tar.gz</a><br/>
<a data-yanked="" href='https://files.example.org/foo-1.1-py3-none-any.whl'>foo-1.1-py3-none-any.whl</a>
<a href="javascript:alert(1)">foo-6.6.tar.gz</a>
</body></html>`
	doc, err := parsePage("https://index.example.org/simple/foo/", "foo", []byte(page), "text/html")
	if err != nil || len(doc.Files) != 2 {
		t.Fatalf("parsePage = %+v, %v", doc, err)
	}
	f := doc.Files[0]
	if f.URL != "https://index.example.org/packages/ab/foo-1.0.tar.gz" || f.SHA256[:2] != "aa" || f.RequiresPython != ">=3.8" ||
		f.Version != "1.0" || f.Yanked {
		t.Errorf("first = %+v", f)
	}
	if g := doc.Files[1]; !g.Yanked || g.Version != "1.1" || g.URL != "https://files.example.org/foo-1.1-py3-none-any.whl" {
		t.Errorf("second = %+v", g)
	}
}
