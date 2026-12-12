// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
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

// archiveSuffixes are the package files whose content is scanned: npm, Cargo, Helm and source tarballs, gems,
// Java archives, Python wheels and eggs, NuGet packages and other zips.
var archiveSuffixes = []string{
	".tgz", ".tar.gz", ".tar", ".gem", ".crate",
	".jar", ".war", ".ear", ".aar", ".whl", ".egg", ".zip", ".nupkg",
}

// IsScannedArchive reports whether a package file at path is a content-scanned archive.
func IsScannedArchive(p string) bool {
	p = strings.ToLower(p)
	for _, s := range archiveSuffixes {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

// maxNesting is how deep archives inside archives are extracted, such as a gem's data.tar.gz. Nested zips (jars in
// a fat jar) are left whole: Trivy reads them itself.
const maxNesting = 2

// unscannable is why an archive cannot be scanned safely: over a limit, an unsafe entry path, or not a readable
// archive. It is stored as the scan's outcome, not retried.
type unscannable struct{ reason string }

func (u *unscannable) Error() string { return u.reason }

func refuse(format string, args ...any) error { return &unscannable{fmt.Sprintf(format, args...)} }

// archiveRun scans the archive open reads, of the given size, with scanner.
func archiveRun(scanner ArchiveScanner, lim ArchiveLimits, size int64, open func(context.Context) (io.ReadCloser, error)) scanRun {
	return func(ctx context.Context) (string, scanOutcome, error) {
		start := time.Now()
		findings, err := scanArchive(ctx, scanner, lim, size, open)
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

func scanArchive(ctx context.Context, scanner ArchiveScanner, lim ArchiveLimits, size int64, open func(context.Context) (io.ReadCloser, error)) ([]Finding, error) {
	if size > lim.MaxSize {
		return nil, refuse("the archive is larger than the scan limit (%s)", repo.ByteSize(lim.MaxSize))
	}
	dir, err := os.MkdirTemp("", "stashyard-archive-")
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
	n, err := io.Copy(f, io.LimitReader(rc, lim.MaxSize+1))
	_ = rc.Close()
	if err != nil {
		return nil, fmt.Errorf("read archive: %w", err)
	}
	if n > lim.MaxSize {
		return nil, refuse("the archive is larger than the scan limit (%s)", repo.ByteSize(lim.MaxSize))
	}
	content := filepath.Join(dir, "content")
	if err := extractArchive(ctx, f, n, content, lim); err != nil {
		return nil, err
	}
	return scanner.ScanDir(ctx, content)
}

// extractArchive safely extracts the zip, tar or gzipped tar in f (size bytes) into dir, which it creates. Entries
// that would land outside dir make the archive unscannable; links and special files are skipped; the limits cap
// the number of entries and the bytes written, however the archive describes its sizes.
func extractArchive(ctx context.Context, f io.ReaderAt, size int64, dir string, lim ArchiveLimits) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	x := &extractor{ctx: ctx, root: root, lim: lim, budget: lim.MaxExtractedSize}
	head := make([]byte, 512)
	n, _ := f.ReadAt(head, 0)
	head = head[:n]
	if bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06")) {
		return x.zip(f, size)
	}
	ok, err := x.stream(bufio.NewReader(io.NewSectionReader(f, 0, size)), "", 0)
	if err == nil && !ok {
		return refuse("not a zip, tar or gzip archive")
	}
	return err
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
		return refuse("cannot create %q: %v", name, err)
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
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return refuse("cannot create %q: %v", name, pe.Err)
		}
		return err
	}
	n, err := io.Copy(w, io.LimitReader(r, x.budget+1))
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	x.budget -= n
	if x.budget < 0 {
		return refuse("the archive extracts to more than the scan limit (%s)", repo.ByteSize(x.lim.MaxExtractedSize))
	}
	if err != nil {
		return refuse("cannot read %q: %v", name, err)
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
		if err != nil || !keep {
			return true, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = x.mkdir(name)
		case tar.TypeReg:
			err = x.file(name, tr, depth)
		default:
			// Links, devices and other special files are not extracted: a link could point outside the root.
		}
		if err != nil {
			return true, err
		}
	}
}

func (x *extractor) zip(f io.ReaderAt, size int64) error {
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
		case mode.IsRegular():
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
			// Links and special files are skipped, as in tar archives.
		}
		if err != nil {
			return err
		}
	}
	return nil
}
