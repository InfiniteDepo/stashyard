// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// ArchiveScanner scans the extracted content of a package archive: vendored code and bundled binaries the
// package's own coordinates do not cover.
type ArchiveScanner interface {
	// Name identifies the scanner in stored results.
	Name() string
	// ScanDir returns the vulnerabilities found in the files under dir, merged by id.
	ScanDir(ctx context.Context, dir string) ([]Finding, error)
}

// ArchiveLimits bound the content scan of one archive. An archive over a limit is not scanned, and the policy
// counts that as a violation (RuleContentScan), so it is blocked in block mode.
type ArchiveLimits struct {
	// MaxSize caps the archive itself.
	MaxSize int64
	// MaxExtractedSize caps the total size of the extracted files, against zip and gzip bombs.
	MaxExtractedSize int64
	// MaxFiles caps the number of entries.
	MaxFiles int
}

// DefaultArchiveLimits are the limits when none are configured.
var DefaultArchiveLimits = ArchiveLimits{MaxSize: 512 << 20, MaxExtractedSize: 2 << 30, MaxFiles: 100_000}

// ArchiveKind is how a content-scanned package file is read.
type ArchiveKind int

const (
	// TarArchive is a tar, gzipped or not: npm, Cargo and Helm packages, source tarballs and gems.
	TarArchive ArchiveKind = iota + 1
	// ZipArchive is a zip: Java archives, Python wheels and eggs, NuGet packages.
	ZipArchive
)

var (
	archiveMu sync.RWMutex
	// archiveSuffixes are the registered file name suffixes of content-scanned package files, with their kind.
	archiveSuffixes = map[string]ArchiveKind{}
)

// RegisterArchiveSuffixes names package files whose content is scanned, by the end of their name (lower case, with
// the dot), and how they are read. The name decides, never the content, so a file that is both a valid tar and a
// valid zip is read the way its clients read it. Formats call it at init time for the package files they serve; a
// suffix several formats share may be registered by each. It panics on a suffix registered as both kinds, or not
// lower case with a dot, which are programming errors.
func RegisterArchiveSuffixes(kind ArchiveKind, suffixes ...string) {
	archiveMu.Lock()
	defer archiveMu.Unlock()
	for _, s := range suffixes {
		if !strings.HasPrefix(s, ".") || s != strings.ToLower(s) || (kind != TarArchive && kind != ZipArchive) {
			panic("archive suffix registered without a dot, not in lower case, or of no kind: " + s)
		}
		if k, dup := archiveSuffixes[s]; dup && k != kind {
			panic("archive suffix registered as both a tar and a zip: " + s)
		}
		archiveSuffixes[s] = kind
	}
}

// ArchiveSuffixes returns the registered archive suffixes with their kind.
func ArchiveSuffixes() map[string]ArchiveKind {
	archiveMu.RLock()
	defer archiveMu.RUnlock()
	return maps.Clone(archiveSuffixes)
}

// archiveKind is the kind of archive a file at path p is, from its name; zero if it is not a scanned archive.
func archiveKind(p string) ArchiveKind {
	p = strings.ToLower(p)
	archiveMu.RLock()
	defer archiveMu.RUnlock()
	kind := ArchiveKind(0)
	for s, k := range archiveSuffixes {
		// A name matches suffixes of one kind only (no suffix of one kind ends in one of the other); should that
		// ever change, a zip suffix wins, as extraction checked zips first.
		if strings.HasSuffix(p, s) && kind != ZipArchive {
			kind = k
		}
	}
	return kind
}

// IsScannedArchive reports whether a package file at path is a content-scanned archive.
func IsScannedArchive(p string) bool { return archiveKind(p) != 0 }

// maxNesting is how deep archives inside archives are extracted, such as a gem's data.tar.gz. Nested zips (jars in
// a fat jar) are left whole: Trivy reads them itself.
const maxNesting = 2

// unscannable is why an archive cannot be scanned safely: over a limit, an unsafe entry path, or not a readable
// archive. It is stored as the scan's outcome, not retried.
type unscannable struct{ reason string }

func (u *unscannable) Error() string { return u.reason }

func refuse(format string, args ...any) error { return &unscannable{fmt.Sprintf(format, args...)} }

// localFailure reports whether err is this node's problem rather than the archive's: a full disk, too many open
// files, an I/O error. Such errors fail the scan, which is retried, instead of storing the archive as unscannable.
func localFailure(err error) bool {
	for _, e := range []error{syscall.ENOSPC, syscall.EDQUOT, syscall.EMFILE, syscall.ENFILE, syscall.EIO,
		syscall.EROFS, syscall.ENOMEM, syscall.EACCES, syscall.EPERM} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// fsError classifies an error from creating an entry: a local failure as it is, otherwise the archive's fault (a
// name clashing with another entry's, for one).
func fsError(err error, format string, args ...any) error {
	if localFailure(err) {
		return fmt.Errorf(format+": %w", append(args, err)...)
	}
	return refuse(format+": %v", append(args, err)...)
}

// archiveRun scans the archive open reads, of the given size and stored at path name, with scanner. tempDir holds
// the copy and the extracted files ("" for the system's temporary directory).
func archiveRun(scanner ArchiveScanner, lim ArchiveLimits, tempDir, name string, size int64, open func(context.Context) (io.ReadCloser, error)) scanRun {
	return func(ctx context.Context) (string, scanOutcome, error) {
		start := time.Now()
		findings, err := scanArchive(ctx, scanner, lim, tempDir, name, size, open)
		var u *unscannable
		if errors.As(err, &u) {
			metrics.VulnArchiveScanDuration.WithLabelValues("none", "skipped").Observe(time.Since(start).Seconds())
			return "none", scanOutcome{Skipped: "not content-scanned: " + u.reason}, nil
		}
		result := "ok"
		if err != nil {
			result = "error"
		}
		metrics.VulnArchiveScanDuration.WithLabelValues(scanner.Name(), result).Observe(time.Since(start).Seconds())
		return scanner.Name(), scanOutcome{Findings: findings}, err
	}
}

func scanArchive(ctx context.Context, scanner ArchiveScanner, lim ArchiveLimits, tempDir, name string, size int64, open func(context.Context) (io.ReadCloser, error)) ([]Finding, error) {
	if size > lim.MaxSize {
		return nil, refuse("the archive is larger than the scan limit (%s)", repo.ByteSize(lim.MaxSize))
	}
	dir, err := os.MkdirTemp(tempDir, "stashyard-archive-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	f, err := os.Create(filepath.Join(dir, "archive")) // #nosec G304 -- a fixed name in our temporary directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	rc, err := open(ctx)
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	n, err := io.Copy(f, io.LimitReader(rc, lim.MaxSize+1)) // a local copy: Trivy and zip need random access
	_ = rc.Close()
	if err != nil {
		return nil, fmt.Errorf("read archive: %w", err)
	}
	if n > lim.MaxSize {
		return nil, refuse("the archive is larger than the scan limit (%s)", repo.ByteSize(lim.MaxSize))
	}
	content := filepath.Join(dir, "content")
	if err := extractArchive(ctx, f, name, n, content, lim); err != nil {
		return nil, err
	}
	return scanner.ScanDir(ctx, content)
}

// extractArchive safely extracts the zip, tar or gzipped tar in f (size bytes), stored at path name, into dir,
// which it creates. name's suffix says which kind of archive it is. Entries that would land outside dir make the
// archive unscannable; links and devices are skipped; the limits cap the number of entries and the bytes written,
// however the archive describes its sizes.
func extractArchive(ctx context.Context, f io.ReaderAt, name string, size int64, dir string, lim ArchiveLimits) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	x := &extractor{ctx: ctx, root: root, lim: lim, budget: lim.MaxExtractedSize}
	if archiveKind(name) == ZipArchive {
		return x.zip(f, size)
	}
	ok, err := x.stream(bufio.NewReader(io.NewSectionReader(f, 0, size)), "", 0)
	if err == nil && !ok {
		return refuse("not a tar or gzipped tar archive")
	}
	return err
}

// errWriter remembers a write error, to tell it from a read error after io.Copy.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

type extractor struct {
	ctx    context.Context
	root   *os.Root
	lim    ArchiveLimits
	budget int64 // bytes left to write
	files  int
}

func isTar(head []byte) bool { return len(head) >= 262 && string(head[257:262]) == "ustar" }

func isGzip(head []byte) bool { return len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b }

// safeName joins an entry name to prefix inside the extraction root. ok is false for a name to skip (the root
// itself); an error is returned for a name that would escape it.
func safeName(prefix, name string) (string, bool, error) {
	clean := path.Clean(strings.ReplaceAll(name, `\`, "/"))
	if clean == "." {
		return "", false, nil
	}
	if !filepath.IsLocal(clean) || strings.ContainsRune(clean, 0) {
		return "", false, refuse("unsafe path %q in the archive", name)
	}
	return path.Join(prefix, clean), true, nil
}

// entry counts an entry against the limits.
func (x *extractor) entry() error {
	if err := x.ctx.Err(); err != nil {
		return err
	}
	x.files++
	if x.files > x.lim.MaxFiles {
		return refuse("the archive has more than %d entries", x.lim.MaxFiles)
	}
	return nil
}

func (x *extractor) mkdir(name string) error {
	if err := x.root.MkdirAll(name, 0o700); err != nil {
		return fsError(err, "cannot create %q", name)
	}
	return nil
}

// file writes an entry, or extracts it in place when it is a nested tar archive.
func (x *extractor) file(name string, r io.Reader, depth int) error {
	if depth < maxNesting && (strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz") || strings.HasSuffix(name, ".tar")) {
		br := bufio.NewReader(r)
		ok, err := x.stream(br, name+".d", depth+1)
		if err != nil || ok {
			return err
		}
		r = br // not an archive after all: write it as it is
	}
	if dir := path.Dir(name); dir != "." {
		if err := x.mkdir(dir); err != nil {
			return err
		}
	}
	w, err := x.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fsError(err, "cannot create %q", name)
	}
	ew := &errWriter{w: w}
	n, err := io.Copy(ew, io.LimitReader(r, x.budget+1))
	cerr := w.Close()
	x.budget -= n
	switch {
	case ew.err != nil:
		return fmt.Errorf("write %q: %w", name, ew.err) // this node's disk: retried
	case cerr != nil:
		return fmt.Errorf("write %q: %w", name, cerr)
	case x.budget < 0:
		return refuse("the archive extracts to more than the scan limit (%s)", repo.ByteSize(x.lim.MaxExtractedSize))
	case err != nil:
		return refuse("cannot read %q: %v", name, err) // the archive's data is corrupt
	}
	return nil
}

// stream extracts a tar or gzipped tar under prefix. ok is false, with nothing read, if r is neither.
func (x *extractor) stream(r *bufio.Reader, prefix string, depth int) (ok bool, err error) {
	head, _ := r.Peek(512)
	var src io.Reader = r
	if isGzip(head) {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return true, refuse("corrupt gzip stream: %v", err)
		}
		defer func() { _ = gz.Close() }()
		br := bufio.NewReader(gz)
		if head, _ = br.Peek(512); !isTar(head) {
			if depth == 0 {
				return true, refuse("the gzip stream is not a tar archive")
			}
			return true, x.file(prefix, br, maxNesting) // a compressed single file: keep it, decompressed
		}
		src = br
	} else if !isTar(head) {
		return false, nil
	}
	tr := tar.NewReader(src)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		if err != nil {
			return true, refuse("corrupt tar archive: %v", err)
		}
		if err := x.entry(); err != nil {
			return true, err
		}
		name, keep, err := safeName(prefix, hdr.Name)
		if err != nil {
			return true, err
		}
		if !keep {
			continue // the root itself, such as the "./" that tar -C dir . writes first
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = x.mkdir(name)
		case tar.TypeReg, tar.TypeCont, tar.TypeGNUSparse: // the reader reports the old TypeRegA as TypeReg
			// Contiguous and sparse files carry data like regular ones (the reader expands sparse holes).
			err = x.file(name, tr, depth)
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			// Not extracted: a link could point outside the root, and devices and pipes carry no data.
		default:
			err = refuse("entry %q has a tar type (%q) the scan does not read", hdr.Name, hdr.Typeflag)
		}
		if err != nil {
			return true, err
		}
	}
}

func (x *extractor) zip(f io.ReaderAt, size int64) error {
	// zip.NewReader loads the whole central directory: count its entries first, so millions of tiny ones cannot
	// take the node's memory.
	if err := zipEntries(f, size, x.lim.MaxFiles); err != nil {
		return err
	}
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return refuse("corrupt zip archive: %v", err)
	}
	for _, zf := range zr.File {
		if err := x.entry(); err != nil {
			return err
		}
		name, keep, err := safeName("", zf.Name)
		if err != nil {
			return err
		}
		if !keep {
			continue
		}
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			err = x.mkdir(name)
		case mode&fs.ModeSymlink == 0:
			// Anything but a link is extracted as a file, whatever mode bits it claims: its data is scanned.
			if zf.UncompressedSize64 > uint64(x.budget) { // #nosec G115 -- budget is never negative here
				return refuse("the archive extracts to more than the scan limit (%s)", repo.ByteSize(x.lim.MaxExtractedSize))
			}
			var rc io.ReadCloser
			if rc, err = zf.Open(); err != nil {
				return refuse("cannot read %q: %v", zf.Name, err)
			}
			err = x.file(name, rc, 0)
			_ = rc.Close()
		default:
			// Links are skipped, as in tar archives.
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// zipEntries refuses a zip whose central directory holds more than max entries. It finds the directory as
// zip.NewReader does (the end record, zip64 records, a prefix such as a launcher script before the archive) and walks
// its headers the way that reader does, until one is not a directory header, without keeping them.
func zipEntries(f io.ReaderAt, size int64, maxEntries int) error {
	start, err := zipDirectory(f, size)
	if err != nil {
		return refuse("corrupt zip archive: %v", err)
	}
	r := bufio.NewReader(io.NewSectionReader(f, start, size-start))
	hdr := make([]byte, 46)
	for n := 0; ; n++ {
		if _, err := io.ReadFull(r, hdr); err != nil || binary.LittleEndian.Uint32(hdr) != 0x02014b50 {
			return nil
		}
		if n >= maxEntries {
			return refuse("the archive has more than %d entries", maxEntries)
		}
		skip := int64(binary.LittleEndian.Uint16(hdr[28:])) + int64(binary.LittleEndian.Uint16(hdr[30:])) +
			int64(binary.LittleEndian.Uint16(hdr[32:]))
		if _, err := r.Discard(int(skip)); err != nil {
			return nil
		}
	}
}

// zipDirectory returns the offset of a zip's central directory, computed as archive/zip computes it.
func zipDirectory(f io.ReaderAt, size int64) (int64, error) {
	bLen := min(size, int64(65*1024))
	buf := make([]byte, bLen)
	if _, err := f.ReadAt(buf, size-bLen); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	p := -1
	for i := len(buf) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:]) == 0x06054b50 {
			p = i
			break
		}
	}
	if p < 0 {
		return 0, errors.New("no end of central directory")
	}
	end := size - bLen + int64(p)
	b := buf[p:]
	records := uint64(binary.LittleEndian.Uint16(b[10:]))
	dirSize := uint64(binary.LittleEndian.Uint32(b[12:]))
	dirOffset := uint64(binary.LittleEndian.Uint32(b[16:]))
	if records == 0xffff || dirSize == 0xffffffff || dirOffset == 0xffffffff {
		var err error
		if end, dirSize, dirOffset, err = zip64End(f, size, end, dirSize, dirOffset); err != nil {
			return 0, err
		}
	}
	const maxInt64 = uint64(1<<63 - 1)
	if dirSize > maxInt64 || dirOffset > maxInt64 {
		return 0, errors.New("bad central directory")
	}
	base := end - int64(dirSize) - int64(dirOffset)       // #nosec G115 -- both checked above
	if o := base + int64(dirOffset); o < 0 || o >= size { // #nosec G115 -- checked above
		return 0, errors.New("central directory outside the file")
	}
	if base > 0 {
		// As archive/zip: a directory header at the stated offset means there is no prefix after all.
		h := make([]byte, 4)
		if _, err := f.ReadAt(h, int64(dirOffset)); err == nil && binary.LittleEndian.Uint32(h) == 0x02014b50 { // #nosec G115 -- checked above
			base = 0
		}
	}
	return base + int64(dirOffset), nil // #nosec G115 -- checked above
}

// zip64End reads the zip64 end record that a locator just before the end record at end points to, if there is one,
// and returns its offset and the directory's size and offset from it; otherwise it returns its arguments.
func zip64End(f io.ReaderAt, size, end int64, dirSize, dirOffset uint64) (int64, uint64, uint64, error) {
	loc := make([]byte, 20)
	if end < 20 {
		return end, dirSize, dirOffset, nil
	}
	if _, err := f.ReadAt(loc, end-20); err != nil || binary.LittleEndian.Uint32(loc) != 0x07064b50 {
		return end, dirSize, dirOffset, nil
	}
	off := binary.LittleEndian.Uint64(loc[8:])
	if size < 56 || off > uint64(size-56) { // #nosec G115 -- size-56 is not negative here
		return 0, 0, 0, errors.New("bad zip64 locator")
	}
	rec := make([]byte, 56)
	if _, err := f.ReadAt(rec, int64(off)); err != nil || binary.LittleEndian.Uint32(rec) != 0x06064b50 { // #nosec G115 -- off < size
		return 0, 0, 0, errors.New("bad zip64 end record")
	}
	return int64(off), binary.LittleEndian.Uint64(rec[40:]), binary.LittleEndian.Uint64(rec[48:]), nil // #nosec G115 -- off < size
}
