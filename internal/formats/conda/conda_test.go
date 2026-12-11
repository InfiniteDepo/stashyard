// SPDX-License-Identifier: Apache-2.0

package conda

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/formats/conda/condatest"
)

func TestSplitFile(t *testing.T) {
	for _, c := range []struct {
		file                  string
		name, ver, build, ext string
		ok                    bool
	}{
		{"numpy-1.26.4-py312h8753938_0.conda", "numpy", "1.26.4", "py312h8753938_0", ".conda", true},
		{"python-dateutil-2.9.0-pyhd8ed1ab_0.tar.bz2", "python-dateutil", "2.9.0", "pyhd8ed1ab_0", ".tar.bz2", true},
		{"nover.conda", "", "", "", "", false},
		{"a-1.conda", "", "", "", "", false},
		{"Bad-1.0-0.conda", "Bad", "1.0", "0", ".conda", false},
		{"x-1.0-0.zip", "", "", "", "", false},
	} {
		n, v, b, e, ok := splitFile(c.file)
		if ok != c.ok || (ok && (n != c.name || v != c.ver || b != c.build || e != c.ext)) {
			t.Errorf("splitFile(%q) = %q %q %q %q %v", c.file, n, v, b, e, ok)
		}
	}
}

func TestReadIndexJSON(t *testing.T) {
	doc, idx, err := readIndexJSON(bytes.NewReader(condatest.TarBz2), ".tar.bz2")
	if err != nil || idx.Name != "fixture" || idx.Version != "1.0" || idx.Subdir != "noarch" || doc["noarch"] != "generic" {
		t.Fatalf("tar.bz2: %v %+v %v", doc, idx, err)
	}
	pkg := condatest.Conda("tool", "2.0", "h0_1", "linux-64", "tool", map[string]any{"depends": []string{"python >=3.9"}})
	doc, idx, err = readIndexJSON(bytes.NewReader(pkg), ".conda")
	if err != nil || idx.Name != "tool" || idx.Build != "h0_1" || idx.Subdir != "linux-64" {
		t.Fatalf(".conda: %v %+v %v", doc, idx, err)
	}
	if d, _ := doc["depends"].([]any); len(d) != 1 || d[0] != "python >=3.9" {
		t.Errorf("depends = %v", doc["depends"])
	}
	for _, c := range []struct {
		body []byte
		ext  string
	}{
		{[]byte("not a package"), ".conda"},
		{[]byte("not a package"), ".tar.bz2"},
		{condatest.Conda("Tool", "2.0", "0", "linux-64", "", nil), ".conda"},   // an invalid name
		{condatest.Conda("tool", "2.0", "0", "nowhere", "", nil), ".conda"},    // an invalid subdir
		{condatest.Conda("tool", "2.0", "0", "linux-64", "", nil), ".tar.bz2"}, // the wrong format
	} {
		if _, _, err := readIndexJSON(bytes.NewReader(c.body), c.ext); err == nil {
			t.Errorf("readIndexJSON accepted %q as %s", c.body[:min(len(c.body), 16)], c.ext)
		}
	}
}

func TestEachRecord(t *testing.T) {
	doc := `{"info":{"subdir":"noarch"},"packages":{"a-1-0.tar.bz2":{"name":"a","version":"1","build":"0","sha256":"x"}},` +
		`"packages.conda":{"b-2-0.conda":{"name":"b"}},"removed":["c-1-0.conda"],"repodata_version":1,"signatures":null}`
	var got []string
	err := eachRecord(strings.NewReader(doc), func(section, file string, rec json.RawMessage) error {
		var r record
		_ = json.Unmarshal(rec, &r)
		got = append(got, section+"/"+file+"/"+r.Name)
		return nil
	})
	if err != nil || strings.Join(got, ",") != "packages/a-1-0.tar.bz2/a,packages.conda/b-2-0.conda/b" {
		t.Errorf("eachRecord = %v %v", got, err)
	}
	for _, bad := range []string{`[]`, `{"packages":[]}`, `{"packages":{"a":`} {
		if err := eachRecord(strings.NewReader(bad), func(string, string, json.RawMessage) error { return nil }); err == nil {
			t.Errorf("eachRecord accepted %s", bad)
		}
	}
	if err := eachRecord(strings.NewReader(`{"packages":null}`), func(string, string, json.RawMessage) error { return nil }); err != nil {
		t.Errorf("eachRecord(null packages) = %v", err)
	}
}

func TestEachRecordBounds(t *testing.T) {
	huge := `{"packages":{"a-1-0.tar.bz2":{"name":"` + strings.Repeat("x", maxRecord+8192) + `"}}}`
	if err := eachRecord(strings.NewReader(huge), func(string, string, json.RawMessage) error { return nil }); err == nil {
		t.Error("eachRecord accepted a record larger than maxRecord")
	}
	skipped := `{"info":"` + strings.Repeat("x", maxRecord+8192) + `","packages":{}}`
	if err := eachRecord(strings.NewReader(skipped), func(string, string, json.RawMessage) error { return nil }); err == nil {
		t.Error("eachRecord accepted a skipped value larger than maxRecord")
	}
	// Many small values add up to more than maxRecord: fine.
	var b strings.Builder
	b.WriteString(`{"removed":[`)
	for i := range 100000 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"some-package-1.0-0.tar.bz2"`)
	}
	b.WriteString(`],"packages":{"a-1-0.tar.bz2":{"name":"a"}}}`)
	n := 0
	if err := eachRecord(strings.NewReader(b.String()), func(string, string, json.RawMessage) error { n++; return nil }); err != nil || n != 1 {
		t.Errorf("eachRecord over a large removed list = %d, %v", n, err)
	}
}

func TestMatches(t *testing.T) {
	if n, ok := matches("a-1.0-0.conda", json.RawMessage(`{"name":"a","version":"1.0","build":"0"}`)); !ok || n != "a" {
		t.Error("a matching record does not match")
	}
	for _, rec := range []string{`{"name":"b","version":"1.0","build":"0"}`, `{"name":"a","version":"2.0","build":"0"}`, `[]`} {
		if _, ok := matches("a-1.0-0.conda", json.RawMessage(rec)); ok {
			t.Errorf("%s matches a-1.0-0.conda", rec)
		}
	}
}
