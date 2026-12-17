// SPDX-License-Identifier: Apache-2.0

// Package unpack bounds the work of reading archives and compressed streams. A small compressed file can expand
// to far more data than it holds, and a small archive can describe a huge number of entries: the readers here
// fail with ErrTooLarge once a stream unpacks past a cap or an archive has more entries than allowed, so an
// uploaded or fetched file costs bounded work to read.
package unpack

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrTooLarge means an archive or compressed stream unpacks to more than a cap allows, or holds more entries than
// allowed. Clients get 413 Request Entity Too Large.
var ErrTooLarge = errors.New("the archive is too large unpacked")

// MaxEntries is the default cap on the number of entries read of an archive: far more than packages hold.
const MaxEntries = 100_000

// MaxZstdWindow caps the window a zstd decoder allocates for a stream (zstd's own default allows 512 MiB, set by
// the stream). 128 MiB covers every level zstd compresses at without --long.
const MaxZstdWindow = 128 << 20

// Budget is a number of bytes that several Readers draw from together, so streams nested in one another, or read
// one after another, share one cap.
type Budget struct {
	left  int64 // -1 once the cap is passed
	limit int64
}

// NewBudget returns a Budget of limit bytes.
func NewBudget(limit int64) *Budget { return &Budget{left: max(limit, 0), limit: limit} }

// Reader returns a Reader of r drawing on b.
func (b *Budget) Reader(r io.Reader) *Reader { return &Reader{r: r, b: b} }

// Remaining returns how many bytes may still be read before the cap.
func (b *Budget) Remaining() int64 { return max(b.left, 0) }

// Reader fails with an error wrapping ErrTooLarge once its source holds more than its cap. It never returns the
// bytes past the cap, so a reader of a stream that ends within them cannot succeed with them.
type Reader struct {
	r io.Reader
	b *Budget
}

// NewReader returns a Reader of r capped at limit bytes.
func NewReader(r io.Reader, limit int64) *Reader { return NewBudget(limit).Reader(r) }

func (c *Reader) Read(p []byte) (int, error) {
	b := c.b
	if b.left < 0 {
		return 0, b.tooLarge()
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1] // one byte past the cap tells whether there is more
	}
	n, err := c.r.Read(p)
	if int64(n) <= b.left {
		b.left -= int64(n)
		return n, err
	}
	n, b.left = int(b.left), -1
	return n, b.tooLarge()
}

func (b *Budget) tooLarge() error { return fmt.Errorf("%w: more than %s", ErrTooLarge, size(b.limit)) }

// Remaining returns how many bytes may still be read before the cap: a caller reading several streams within one
// total passes it to the next stream's Reader.
func (c *Reader) Remaining() int64 { return c.b.Remaining() }

// Tar reads a tar stream with its unpacked size and its number of entries capped. Entries skipped by Next are
// read through too, so they count against the size cap.
type Tar struct {
	*tar.Reader
	entries, maxEntries int
}

// NewTar returns a Tar of r (decompressed already), capped at maxBytes read and maxEntries entries.
func NewTar(r io.Reader, maxBytes int64, maxEntries int) *Tar {
	return &Tar{Reader: tar.NewReader(NewReader(r, maxBytes)), maxEntries: maxEntries}
}

// Next advances to the next entry, failing with an error wrapping ErrTooLarge past the entry cap.
func (t *Tar) Next() (*tar.Header, error) {
	hdr, err := t.Reader.Next()
	if err != nil {
		return hdr, err
	}
	if t.entries++; t.entries > t.maxEntries {
		return nil, Entries(t.maxEntries)
	}
	return hdr, nil
}

// Entries is the error for an archive with more than maxEntries entries.
func Entries(maxEntries int) error {
	return fmt.Errorf("%w: more than %d entries", ErrTooLarge, maxEntries)
}

// OpenZip opens a zip after checking that its central directory holds at most maxEntries entries (zip.NewReader
// loads the whole directory into memory). An error wraps ErrTooLarge if the zip has too many entries, and is the
// reader's error otherwise. Reads of the entries are not capped: a caller reading one should cap it with Reader,
// as an entry's declared size is not checked against its data.
func OpenZip(f io.ReaderAt, size int64, maxEntries int) (*zip.Reader, error) {
	if err := ZipEntries(f, size, maxEntries); err != nil {
		return nil, err
	}
	return zip.NewReader(f, size)
}

// ZipEntries refuses a zip whose central directory holds more than maxEntries entries, with an error wrapping
// ErrTooLarge; it returns another error if the directory cannot be found. It finds the directory as zip.NewReader
// does (the end record, zip64 records, a prefix such as a launcher script before the archive) and walks its headers
// the way that reader does, until one is not a directory header, without keeping them.
func ZipEntries(f io.ReaderAt, size int64, maxEntries int) error {
	start, err := zipDirectory(f, size)
	if err != nil {
		return err
	}
	r := bufio.NewReader(io.NewSectionReader(f, start, size-start))
	hdr := make([]byte, 46)
	for n := 0; ; n++ {
		if _, err := io.ReadFull(r, hdr); err != nil || binary.LittleEndian.Uint32(hdr) != 0x02014b50 {
			return nil
		}
		if n >= maxEntries {
			return Entries(maxEntries)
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

// size formats a byte count for an error message.
func size(n int64) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d bytes", n)
}
