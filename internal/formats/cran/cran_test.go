// SPDX-License-Identifier: Apache-2.0

package cran

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestParseFile(t *testing.T) {
	for _, tc := range []struct {
		dir, file string
		ok        bool
		name, ver string
	}{
		{"src/contrib", "data.table_1.16.4.tar.gz", true, "data.table", "1.16.4"},
		{"src/contrib", "R6_2.5-1.tar.gz", true, "R6", "2.5-1"},
		{"bin/windows/contrib/4.5", "R6_2.5.1.zip", true, "R6", "2.5.1"},
		{"bin/macosx/big-sur-arm64/contrib/4.5", "R6_2.5.1.tgz", true, "R6", "2.5.1"},
		{"bin/macosx/contrib/4.2", "R6_2.5.1.tgz", true, "R6", "2.5.1"},
		{"src/contrib", "R6_2.5.1.zip", false, "", ""},
		{"src/contrib", "R6_2.tar.gz", false, "", ""},
		{"src/contrib", "R6_2.5.1a.tar.gz", false, "", ""},
		{"src/contrib", "R_2.5.1.tar.gz", false, "", ""},
		{"src/contrib", "pkg._1.0.tar.gz", false, "", ""},
		{"src/contrib", "6pkg_1.0.tar.gz", false, "", ""},
		{"src/contrib/Archive/R6", "R6_2.5.1.tar.gz", false, "", ""},
		{"bin/windows/contrib/latest", "R6_2.5.1.zip", false, "", ""},
		{"bin/macosx/contrib/contrib/4.5", "R6_2.5.1.tgz", false, "", ""},
		{"bin/linux/contrib/4.5", "R6_2.5.1.tar.gz", false, "", ""},
	} {
		f, ok := parseFile(tc.dir, tc.file)
		if ok != tc.ok || f.name != tc.name || f.version != tc.ver {
			t.Errorf("parseFile(%q, %q) = %+v, %v", tc.dir, tc.file, f, ok)
		}
		if ok && f.path() != tc.dir+"/"+tc.file {
			t.Errorf("path = %q", f.path())
		}
	}
}

func TestDCF(t *testing.T) {
	in := "Package: a\nVersion: 1.0\nImports: b,\n    c (>= 1.0)\n\n\nPackage: b\r\nVersion: 2.0\r\n"
	recs, err := parseDCF([]byte(in))
	if err != nil || len(recs) != 2 {
		t.Fatalf("parseDCF = %v, %v", recs, err)
	}
	if recs[0].get("Imports") != "b,\n    c (>= 1.0)" || recs[1].get("Version") != "2.0" {
		t.Errorf("records = %+v", recs)
	}
	var buf bytes.Buffer
	writeDCF(&buf, recs)
	if want := "Package: a\nVersion: 1.0\nImports: b,\n    c (>= 1.0)\n\nPackage: b\nVersion: 2.0\n"; buf.String() != want {
		t.Errorf("writeDCF = %q", buf.String())
	}
	for _, bad := range []string{" continued\n", "no colon here\n", "Two words: x\n", ": x\n"} {
		if _, err := parseDCF([]byte(bad)); err == nil {
			t.Errorf("parseDCF(%q) accepted", bad)
		}
	}
}

func TestIndexRecordAndDescription(t *testing.T) {
	recs, _ := parseDCF([]byte("Package: a\nTitle: A\nVersion: 1.0\nLicense: MIT\nImports: b\nAuthor: x\n"))
	got := indexRecord(recs[0], "abc")
	var buf bytes.Buffer
	writeDCF(&buf, []record{got})
	if buf.String() != "Package: a\nVersion: 1.0\nImports: b\nLicense: MIT\nMD5sum: abc\n" {
		t.Errorf("indexRecord = %q", buf.String())
	}
	src := pkgFile{dir: srcDir, name: "a", version: "1.0"}
	if err := checkDescription(recs[0], src); err != nil {
		t.Error(err)
	}
	if checkDescription(recs[0], pkgFile{dir: srcDir, name: "a", version: "1.1"}) == nil ||
		checkDescription(recs[0], pkgFile{dir: srcDir, name: "b", version: "1.0"}) == nil ||
		checkDescription(recs[0], pkgFile{dir: "bin/windows/contrib/4.5", name: "a", version: "1.0"}) == nil {
		t.Error("a mismatched DESCRIPTION accepted")
	}
	built := append(recs[0], field{Key: "Built", Value: "R 4.5.0; ; 2026-01-01; windows"})
	if checkDescription(built, src) == nil || checkDescription(built, pkgFile{dir: "bin/windows/contrib/4.5", name: "a", version: "1.0"}) != nil {
		t.Error("Built checks wrong")
	}
}

func TestNewer(t *testing.T) {
	if !newer("1.10", "1.9") || !newer("1.0-2", "1.0-1") || newer("1.0", "1.0") || !newer("1.0.1", "1.0") ||
		!newer("1.0-1", "1.0") || !newer("0.9-12", "0.9.2") {
		t.Error("R version order wrong")
	}
}

func TestDCFLinear(t *testing.T) {
	big := "Package: a\nDescription: x\n" + strings.Repeat(" y\n", 300000) + "Version: 1.0\n"
	start := time.Now()
	recs, err := parseDCF([]byte(big))
	if err != nil || len(recs) != 1 || recs[0].get("Version") != "1.0" {
		t.Fatalf("parseDCF = %d records, %v", len(recs), err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("parseDCF took %v", d)
	}
	if _, err := parseDCF([]byte("Package: a\n" + strings.Repeat("A: b\n", maxFields))); err == nil {
		t.Error("a record with too many fields accepted")
	}
	if _, err := parseDCF([]byte("Package: a\nDescription: x\n" + strings.Repeat(" "+strings.Repeat("y", 1000)+"\n", maxRecord/1000))); err == nil {
		t.Error("a record over the size cap accepted")
	}
}

func TestDuplicateDescriptionFields(t *testing.T) {
	recs, _ := parseDCF([]byte("Package: a\nVersion: 1.0\nVersion: 2.0\n"))
	if checkDescription(recs[0], pkgFile{dir: srcDir, name: "a", version: "1.0"}) == nil {
		t.Error("a DESCRIPTION with two versions accepted")
	}
}
