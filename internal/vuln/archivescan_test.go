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
	"strconv"
	"strings"
	"syscall"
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
		if typ == tar.TypeReg || e.body != "" {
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

// extract extracts archive, stored as a .zip if it starts like one and as a .tgz otherwise; see extractAs.
func extract(t *testing.T, archive []byte, lim ArchiveLimits) (string, error) {
	t.Helper()
	name := "x.tgz"
	if bytes.HasPrefix(archive, []byte("PK")) {
		name = "x.zip"
	}
	return extractAs(t, name, archive, lim)
}

// extractAs extracts archive, stored at path name, into a fresh directory inside a parent directory, and fails the
// test if anything was written to the parent outside it.
func extractAs(t *testing.T, name string, archive []byte, lim ArchiveLimits) (string, error) {
	t.Helper()
	parent := t.TempDir()
	dir := filepath.Join(parent, "content")
	err := extractArchive(context.Background(), bytes.NewReader(archive), name, int64(len(archive)), dir, lim)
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
	// So does what the streams decompress to but nothing writes: each nested stream holds a file named ".",
	// which is skipped, within what one stream may unpack, but not all of them together.
	skipped := gz(t, makeTar(t, tarEntry{name: ".", body: zeros[:3<<19]}))
	var nested []tarEntry
	for i := range 3 {
		nested = append(nested, tarEntry{name: "n" + string(rune('a'+i)) + ".tar.gz", body: string(skipped)})
	}
	if _, err := extract(t, makeTar(t, nested[0]), lim); err != nil {
		t.Fatalf("one nested stream: %v", err)
	}
	_, err = extract(t, makeTar(t, nested...), lim)
	wantUnscannable(t, err, "extracts to more than")

	var entries []zipEntry
	for i := range 11 {
		entries = append(entries, zipEntry{name: strings.Repeat("d/", i) + "f", body: "x"})
	}
	_, err = extract(t, makeZip(t, entries...), lim)
	wantUnscannable(t, err, "more than 10 entries")

	_, err = extract(t, []byte("just some text, not an archive"), lim)
	wantUnscannable(t, err, "not a tar or gzipped tar archive")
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

	name, out, err := archiveRun(sc, testLimits, "", "x.tgz", int64(len(archive)), open)(context.Background())
	if err != nil || name != "fake" || out.Skipped != "" || len(out.Findings) != 1 {
		t.Fatalf("scan = %q %+v %v", name, out, err)
	}
	if len(sc.dirs) != 1 || sc.dirs[0] != "package/package.json" {
		t.Errorf("scanned %v", sc.dirs)
	}

	// Over the size limit: not scanned, recorded as skipped; a lying size is caught while reading.
	small := ArchiveLimits{MaxSize: 10, MaxExtractedSize: 1 << 20, MaxFiles: 10}
	for _, size := range []int64{int64(len(archive)), 5} {
		name, out, err = archiveRun(sc, small, "", "x.tgz", size, open)(context.Background())
		if err != nil || name != "none" || !strings.Contains(out.Skipped, "larger than the scan limit (10)") {
			t.Errorf("size %d: %q %+v %v", size, name, out, err)
		}
	}
	// Unsafe archives are skipped; scanner and read failures are errors, to retry.
	evil := makeZip(t, zipEntry{name: "../x", body: "x"})
	_, out, err = archiveRun(sc, testLimits, "", "x.zip", int64(len(evil)), func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(evil)), nil
	})(context.Background())
	if err != nil || !strings.Contains(out.Skipped, "unsafe path") {
		t.Errorf("unsafe: %+v %v", out, err)
	}
	if len(sc.dirs) != 1 {
		t.Errorf("the scanner ran on a skipped archive: %v", sc.dirs)
	}
	sc.err = errors.New("trivy failed")
	if _, _, err := archiveRun(sc, testLimits, "", "x.tgz", int64(len(archive)), open)(context.Background()); err == nil {
		t.Error("scanner failure not returned")
	}
	if _, _, err := archiveRun(sc, testLimits, "", "x.tgz", 1, func(context.Context) (io.ReadCloser, error) {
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

// TestExtractRootEntry is a regression test: tar -C dir . writes "./" first, and the entries after it must be
// extracted, not dropped with the archive passing as scanned.
func TestExtractRootEntry(t *testing.T) {
	tgz := gz(t, makeTar(t, tarEntry{name: "./", typ: tar.TypeDir}, tarEntry{name: ".", typ: tar.TypeDir},
		tarEntry{name: "./lib/evil", body: "ELF"}))
	dir, err := extract(t, tgz, testLimits)
	if err != nil || !slices.Equal(files(dir), []string{"lib/evil"}) {
		t.Fatalf("files = %v, %v", files(dir), err)
	}
	// And through a scan: the scanner sees the file, so its findings count.
	sc := &fakeArchiveScanner{findings: []Finding{{ID: "CVE-2026-0002", Severity: Critical}}}
	_, out, err := archiveRun(sc, testLimits, "", "evil-1.0.0.tgz", int64(len(tgz)), func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(tgz)), nil
	})(context.Background())
	if err != nil || len(out.Findings) != 1 || len(sc.dirs) != 1 || sc.dirs[0] != "lib/evil" {
		t.Errorf("scan = %+v %v, scanned %v", out, err, sc.dirs)
	}
}

// TestExtractByName checks that the file name, not the content, picks the archive kind.
func TestExtractByName(t *testing.T) {
	tarball := makeTar(t, tarEntry{name: "lib/a.so", body: "ELF"})
	jar := makeZip(t, zipEntry{name: "lib/b.class", body: "CAFEBABE"})
	_, err := extractAs(t, "lib-1.0.jar", tarball, testLimits)
	wantUnscannable(t, err, "corrupt zip")
	_, err = extractAs(t, "pkg-1.0.0.tgz", jar, testLimits)
	wantUnscannable(t, err, "not a tar or gzipped tar archive")
	// A polyglot: a tar whose data ends in a zip. As a jar it is the zip; as a tarball it is the tar.
	poly := makeTar(t, tarEntry{name: "lib/a.so", body: string(jar)})
	dir, err := extractAs(t, "poly-1.0.jar", poly, testLimits)
	if err != nil || !slices.Equal(files(dir), []string{"lib/b.class"}) {
		t.Errorf("as a jar: %v %v", files(dir), err)
	}
	dir, err = extractAs(t, "poly-1.0.tar", poly, testLimits)
	if err != nil || !slices.Equal(files(dir), []string{"lib/a.so"}) {
		t.Errorf("as a tar: %v %v", files(dir), err)
	}
	// An executable jar: a launcher script before the zip.
	dir, err = extractAs(t, "app.jar", append([]byte("#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n"), jar...), testLimits)
	if err != nil || !slices.Equal(files(dir), []string{"lib/b.class"}) {
		t.Errorf("executable jar: %v %v", files(dir), err)
	}
}

func TestExtractTarTypes(t *testing.T) {
	dir, err := extract(t, makeTar(t, tarEntry{name: "contiguous", typ: tar.TypeCont, body: "data"}), testLimits)
	if err != nil || !slices.Equal(files(dir), []string{"contiguous"}) {
		t.Errorf("contiguous file: %v %v", files(dir), err)
	}
	_, err = extract(t, makeTar(t, tarEntry{name: "odd", typ: 'Z', body: "data"}), testLimits)
	wantUnscannable(t, err, "tar type")
}

func TestZipEntriesCountedFirst(t *testing.T) {
	var entries []zipEntry
	for i := range 11 {
		entries = append(entries, zipEntry{name: "f" + string(rune('a'+i)), body: "x"})
	}
	z := makeZip(t, entries...)
	for _, prefix := range []string{"", "#!/bin/sh\nexit 0\n"} {
		b := append([]byte(prefix), z...)
		wantUnscannable(t, zipEntries(bytes.NewReader(b), int64(len(b)), 10), "more than 10 entries")
		if err := zipEntries(bytes.NewReader(b), int64(len(b)), 11); err != nil {
			t.Errorf("prefix %q: 11 entries refused: %v", prefix, err)
		}
	}
	// A zip64 directory (more than 65,534 entries) is found and counted too.
	var big bytes.Buffer
	zw := zip.NewWriter(&big)
	for i := range 70_000 {
		if _, err := zw.CreateHeader(&zip.FileHeader{Name: strconv.Itoa(i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	wantUnscannable(t, zipEntries(bytes.NewReader(big.Bytes()), int64(big.Len()), 69_999), "more than 69999 entries")
	if err := zipEntries(bytes.NewReader(big.Bytes()), int64(big.Len()), 70_000); err != nil {
		t.Errorf("zip64: %v", err)
	}
	// Before anything else is read: an unsafe first entry is not what refuses a zip with too many entries.
	b := makeZip(t, append([]zipEntry{{name: "../evil", body: "x"}}, entries...)...)
	_, err := extract(t, b, ArchiveLimits{MaxSize: 1 << 20, MaxExtractedSize: 1 << 20, MaxFiles: 10})
	wantUnscannable(t, err, "more than 10 entries")
}

func TestLocalFailuresAreRetried(t *testing.T) {
	for _, err := range []error{syscall.ENOSPC, syscall.EMFILE, &fs.PathError{Op: "open", Path: "x", Err: syscall.EDQUOT}} {
		var u *unscannable
		if e := fsError(err, "cannot create %q", "x"); errors.As(e, &u) || !errors.Is(e, err) {
			t.Errorf("%v: %v is stored as unscannable", err, e)
		}
	}
	wantUnscannable(t, fsError(&fs.PathError{Op: "mkdir", Path: "x", Err: syscall.ENOTDIR}, "cannot create %q", "x"),
		"cannot create")
	// A write that fails is a plain error.
	x := &extractor{ctx: context.Background(), lim: testLimits, budget: 1 << 20}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	x.root = root
	if err := x.file("f", iotest(), 0); err == nil {
		t.Fatal("read failure not returned")
	} else if u := (*unscannable)(nil); !errors.As(err, &u) {
		t.Errorf("a corrupt entry is not unscannable: %v", err)
	}
}

// iotest is a reader that fails, as a corrupt compressed entry does.
func iotest() io.Reader { return io.MultiReader(strings.NewReader("ab"), errReader{}) }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("flate: corrupt input") }
