// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/repo"
)

type tarEntry struct {
	name, body, link string
	typ              byte
}

func makeTar(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type zipEntry struct {
	name, body string
	mode       fs.FileMode
}

func makeZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var testLimits = ArchiveLimits{MaxSize: 1 << 20, MaxExtractedSize: 1 << 20, MaxFiles: 100}

// extract extracts archive into a fresh directory inside a parent directory, and fails the test if anything was
// written to the parent outside it.
func extract(t *testing.T, archive []byte, lim ArchiveLimits) (string, error) {
	t.Helper()
	parent := t.TempDir()
	dir := filepath.Join(parent, "content")
	err := extractArchive(context.Background(), bytes.NewReader(archive), int64(len(archive)), dir, lim)
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if e.Name() != "content" {
			t.Errorf("extraction wrote %s outside its directory", e.Name())
		}
	}
	return dir, err
}

func files(dir string) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	slices.Sort(out)
	return out
}

func wantUnscannable(t *testing.T, err error, reason string) {
	t.Helper()
	var u *unscannable
	if !errors.As(err, &u) || !strings.Contains(u.reason, reason) {
		t.Errorf("err = %v, want unscannable with %q", err, reason)
	}
}

func TestIsScannedArchive(t *testing.T) {
	for p, want := range map[string]bool{
		"left-pad/-/left-pad-1.3.0.tgz": true, "org/example/lib/1.0/lib-1.0.jar": true, "pkg-1.0-py3-none-any.whl": true,
		"gems/rails-7.1.0.gem": true, "x-1.0.0.crate": true, "Example.1.0.0.nupkg": true, "src-1.0.TAR.GZ": true,
		"org/example/lib/1.0/lib-1.0.pom": false, "lib-1.0.jar.sha1": false, "index.yaml": false,
	} {
		if got := IsScannedArchive(p); got != want {
			t.Errorf("IsScannedArchive(%q) = %v", p, got)
		}
	}
}

func TestExtractTarGzipAndNested(t *testing.T) {
	// A gem: a plain tar holding metadata.gz and data.tar.gz, whose files are what matters.
	data := gz(t, makeTar(t, tarEntry{name: "lib/x.rb", body: "puts 1"}, tarEntry{name: "vendor/bin/tool", body: "ELF"}))
	gem := makeTar(t, tarEntry{name: "metadata.gz", body: string(gz(t, []byte("--- spec")))},
		tarEntry{name: "data.tar.gz", body: string(data)})
	dir, err := extract(t, gem, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := files(dir); !slices.Equal(got, []string{"data.tar.gz.d/lib/x.rb", "data.tar.gz.d/vendor/bin/tool", "metadata.gz"}) {
		t.Errorf("files = %v", got)
	}
	// An npm tarball, with ./-prefixed names, a directory entry, and links that are skipped.
	npm := gz(t, makeTar(t,
		tarEntry{name: "./package/", typ: tar.TypeDir},
		tarEntry{name: "./package/package.json", body: `{"name":"x"}`},
		tarEntry{name: "package/escape", typ: tar.TypeSymlink, link: "../../../etc/passwd"},
		tarEntry{name: "package/hard", typ: tar.TypeLink, link: "/etc/passwd"},
		tarEntry{name: "package/fifo", typ: tar.TypeFifo},
		tarEntry{name: "package/escape/x", body: "under a skipped link: a plain directory"},
	))
	dir, err = extract(t, npm, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := files(dir); !slices.Equal(got, []string{"package/escape/x", "package/package.json"}) {
		t.Errorf("files = %v", got)
	}
	// A nested .tgz that is not an archive is written as it is.
	dir, err = extract(t, makeTar(t, tarEntry{name: "fake.tgz", body: "plain text"}), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "fake.tgz")); string(b) != "plain text" { // #nosec G304 -- test file
		t.Errorf("fake.tgz = %q", b)
	}
}

func TestExtractRefusesTraversal(t *testing.T) {
	for _, name := range []string{"../evil", "/etc/evil", "a/../../evil", `..\evil`} {
		_, err := extract(t, gz(t, makeTar(t, tarEntry{name: name, body: "x"})), testLimits)
		wantUnscannable(t, err, "unsafe path")
		_, err = extract(t, makeZip(t, zipEntry{name: name, body: "x"}), testLimits)
		wantUnscannable(t, err, "unsafe path")
	}
	// Inside a nested archive too.
	inner := gz(t, makeTar(t, tarEntry{name: "../../../evil", body: "x"}))
	_, err := extract(t, makeTar(t, tarEntry{name: "data.tar.gz", body: string(inner)}), testLimits)
	wantUnscannable(t, err, "unsafe path")
	// "a/../b" stays inside and is fine.
	dir, err := extract(t, makeTar(t, tarEntry{name: "a/../b", body: "x"}), testLimits)
	if err != nil || !slices.Equal(files(dir), []string{"b"}) {
		t.Errorf("a/../b: %v %v", err, files(dir))
	}
}

func TestExtractZip(t *testing.T) {
	jar := makeZip(t,
		zipEntry{name: "META-INF/", mode: fs.ModeDir | 0o755},
		zipEntry{name: "META-INF/MANIFEST.MF", body: "Manifest-Version: 1.0"},
		zipEntry{name: "BOOT-INF/lib/dep-1.0.jar", body: "inner jar, left whole"},
		zipEntry{name: "link", body: "/etc/passwd", mode: fs.ModeSymlink | 0o777},
		zipEntry{name: `win\path.txt`, body: "x"},
	)
	dir, err := extract(t, jar, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := files(dir); !slices.Equal(got, []string{"BOOT-INF/lib/dep-1.0.jar", "META-INF/MANIFEST.MF", "win/path.txt"}) {
		t.Errorf("files = %v", got)
	}
}

func TestExtractLimits(t *testing.T) {
	zeros := strings.Repeat("\x00", 4<<20) // compresses to a few KB: a small bomb
	lim := ArchiveLimits{MaxSize: 1 << 20, MaxExtractedSize: 1 << 20, MaxFiles: 10}

	_, err := extract(t, gz(t, makeTar(t, tarEntry{name: "zeros", body: zeros})), lim)
	wantUnscannable(t, err, "extracts to more than the scan limit (1MiB)")
	_, err = extract(t, makeZip(t, zipEntry{name: "zeros", body: zeros}), lim)
	wantUnscannable(t, err, "extracts to more than the scan limit")
	// The total counts, not each file.
	var many []tarEntry
	for i := range 3 {
		many = append(many, tarEntry{name: "f" + string(rune('a'+i)), body: zeros[:400<<10]})
	}
	_, err = extract(t, gz(t, makeTar(t, many...)), lim)
	wantUnscannable(t, err, "extracts to more than")
	// Nested archives share the budget.
	inner := gz(t, makeTar(t, tarEntry{name: "zeros", body: zeros}))
	_, err = extract(t, makeTar(t, tarEntry{name: "data.tar.gz", body: string(inner)}), lim)
	wantUnscannable(t, err, "extracts to more than")

	var entries []zipEntry
	for i := range 11 {
		entries = append(entries, zipEntry{name: strings.Repeat("d/", i) + "f", body: "x"})
	}
	_, err = extract(t, makeZip(t, entries...), lim)
	wantUnscannable(t, err, "more than 10 entries")

	_, err = extract(t, []byte("just some text, not an archive"), lim)
	wantUnscannable(t, err, "not a zip, tar or gzip archive")
	_, err = extract(t, gz(t, []byte("gzip of plain text")), lim)
	wantUnscannable(t, err, "not a tar archive")
	_, err = extract(t, append([]byte("PK\x03\x04"), "truncated"...), lim)
	wantUnscannable(t, err, "corrupt zip")
}

type fakeArchiveScanner struct {
	dirs     []string
	findings []Finding
	err      error
}

func (f *fakeArchiveScanner) Name() string { return "fake" }

func (f *fakeArchiveScanner) ScanDir(_ context.Context, dir string) ([]Finding, error) {
	f.dirs = append(f.dirs, strings.Join(files(dir), ","))
	return f.findings, f.err
}

func TestArchiveRun(t *testing.T) {
	archive := gz(t, makeTar(t, tarEntry{name: "package/package.json", body: "{}"}))
	open := func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(archive)), nil }
	sc := &fakeArchiveScanner{findings: []Finding{{ID: "CVE-2026-0001", Severity: High}}}

	name, out, err := archiveRun(sc, testLimits, int64(len(archive)), open)(context.Background())
	if err != nil || name != "fake" || out.Skipped != "" || len(out.Findings) != 1 {
		t.Fatalf("scan = %q %+v %v", name, out, err)
	}
	if len(sc.dirs) != 1 || sc.dirs[0] != "package/package.json" {
		t.Errorf("scanned %v", sc.dirs)
	}

	// Over the size limit: not scanned, recorded as skipped; a lying size is caught while reading.
	small := ArchiveLimits{MaxSize: 10, MaxExtractedSize: 1 << 20, MaxFiles: 10}
	for _, size := range []int64{int64(len(archive)), 5} {
		name, out, err = archiveRun(sc, small, size, open)(context.Background())
		if err != nil || name != "none" || !strings.Contains(out.Skipped, "larger than the scan limit (10)") {
			t.Errorf("size %d: %q %+v %v", size, name, out, err)
		}
	}
	// Unsafe archives are skipped; scanner and read failures are errors, to retry.
	evil := makeZip(t, zipEntry{name: "../x", body: "x"})
	_, out, err = archiveRun(sc, testLimits, int64(len(evil)), func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(evil)), nil
	})(context.Background())
	if err != nil || !strings.Contains(out.Skipped, "unsafe path") {
		t.Errorf("unsafe: %+v %v", out, err)
	}
	if len(sc.dirs) != 1 {
		t.Errorf("the scanner ran on a skipped archive: %v", sc.dirs)
	}
	sc.err = errors.New("trivy failed")
	if _, _, err := archiveRun(sc, testLimits, int64(len(archive)), open)(context.Background()); err == nil {
		t.Error("scanner failure not returned")
	}
	if _, _, err := archiveRun(sc, testLimits, 1, func(context.Context) (io.ReadCloser, error) {
		return nil, errors.New("storage down")
	})(context.Background()); err == nil {
		t.Error("open failure not returned")
	}
}

func TestUnscannedArchivePolicy(t *testing.T) {
	now := time.Now()
	s := Subject{Repository: "r", Path: "x.tgz", Digest: "sha256:abc", Archive: true,
		Unscanned: "not content-scanned: the archive is larger than the scan limit (1MiB)"}
	block := Policy{Mode: repo.VulnBlock, Severities: []string{Critical, High}}
	d := evaluate(block, s, nil, nil, now)
	if !d.Blocked || len(d.Violations) != 1 || d.Violations[0].Rule != RuleContentScan {
		t.Fatalf("block = %+v", d)
	}
	if msg := d.Message("", ""); !strings.Contains(msg, "larger than the scan limit") {
		t.Errorf("message = %q", msg)
	}
	report := block
	report.Mode = repo.VulnReportOnly
	if d := evaluate(report, s, nil, nil, now); !d.Failed || d.Blocked {
		t.Errorf("report-only = %+v", d)
	}
	waive := &Exception{ID: 3, Repository: "r", Digest: "sha256:abc", Rules: []string{RuleContentScan}, ExpiresAt: now.Add(time.Hour)}
	if d := evaluate(block, s, nil, []*Exception{waive}, now); d.Failed || d.Violations[0].Exception != 3 {
		t.Errorf("waived = %+v", d)
	}
	s.Unscanned = ""
	if d := evaluate(block, s, nil, nil, now); d.Failed || len(d.Violations) != 0 {
		t.Errorf("scanned = %+v", d)
	}

	merged := mergeFindings([]Finding{{ID: "GHSA-1", Aliases: []string{"CVE-1"}}}, []Finding{{ID: "CVE-1"}, {ID: "CVE-2"}, {ID: "CVE-2"}})
	if len(merged) != 2 || merged[1].ID != "CVE-2" {
		t.Errorf("merged = %+v", merged)
	}
}
