// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/infinitedepo/stashyard/internal/unpack"
)

// maxControl caps a package's control file, and maxControlTar its control.tar unpacked (maintainer scripts and
// file lists are small): a small, compressed member must not cost unbounded work to read.
const (
	maxControl    = 1 << 20
	maxControlTar = 64 << 20
)

// capReader fails once more than n bytes are read through it.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, errors.New("control.tar is larger than 64 MiB unpacked")
	}
	return n, err
}

// field is one field of a Debian control paragraph; a multi-line value keeps its continuation lines (each
// starting with a space), without the final newline.
type field struct {
	Name  string `json:"k"`
	Value string `json:"v"`
}

// paragraph is a control paragraph: a package's control file, or a stanza of a Packages or Release file.
type paragraph []field

func (p paragraph) get(name string) string {
	for _, f := range p {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

func (p paragraph) write(b *bytes.Buffer) {
	for _, f := range p {
		b.WriteString(f.Name)
		b.WriteString(": ")
		b.WriteString(f.Value)
		b.WriteByte('\n')
	}
}

const (
	// maxLine caps a line of a control, Packages or Release file, and maxParagraph a paragraph.
	maxLine      = 1 << 20
	maxParagraph = 8 << 20
)

// readParagraphs calls fn for each paragraph of a control file, Packages file or Release file. Its work is
// linear in the input: a field's continuation lines are joined once, when the field ends.
func readParagraphs(r io.Reader, fn func(paragraph) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	var p paragraph
	var lines []string // the current field's value, line by line
	size := 0
	endField := func() {
		if len(lines) > 0 {
			p[len(p)-1].Value = strings.Join(lines, "\n")
			lines = lines[:0]
		}
	}
	flush := func() error {
		endField()
		if len(p) == 0 {
			return nil
		}
		err := fn(p)
		p, size = nil, 0
		return err
	}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if size += len(line) + 1; size > maxParagraph {
			return errors.New("a paragraph is larger than 8 MiB")
		}
		switch {
		case strings.TrimSpace(line) == "":
			if err := flush(); err != nil {
				return err
			}
		case line[0] == ' ' || line[0] == '\t':
			if len(p) > 0 {
				lines = append(lines, line)
			}
		case line[0] == '#':
		default:
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				return fmt.Errorf("invalid control line %q", truncate(line, 80))
			}
			endField()
			p = append(p, field{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
			lines = append(lines, strings.TrimSpace(value))
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return errors.New("a line is longer than 1 MiB")
		}
		return err
	}
	return flush()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// readDeb reads a .deb's control file: an ar archive with a debian-binary member, then control.tar (plain or
// compressed with gzip, xz or zstd) holding ./control.
func readDeb(r io.Reader) (paragraph, error) {
	br := bufio.NewReader(r)
	magic := make([]byte, 8)
	if _, err := io.ReadFull(br, magic); err != nil || string(magic) != "!<arch>\n" {
		return nil, errors.New("not a Debian package (no ar header)")
	}
	for {
		hdr := make([]byte, 60)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return nil, errors.New("the package has no control.tar member")
		}
		name := strings.TrimSuffix(strings.TrimSpace(string(hdr[0:16])), "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		if err != nil || size < 0 || string(hdr[58:60]) != "`\n" {
			return nil, errors.New("invalid ar member header")
		}
		body := io.LimitReader(br, size)
		if strings.HasPrefix(name, "control.tar") {
			return readControlTar(name, body)
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			return nil, err
		}
		if size%2 == 1 {
			if _, err := br.Discard(1); err != nil {
				return nil, err
			}
		}
	}
}

func readControlTar(name string, r io.Reader) (paragraph, error) {
	var err error
	switch strings.TrimPrefix(name, "control.tar") {
	case "":
	case ".gz":
		r, err = gzip.NewReader(r)
	case ".xz":
		r, err = xz.NewReader(r)
	case ".zst":
		var d *zstd.Decoder
		if d, err = zstd.NewReader(r, zstd.WithDecoderMaxMemory(unpack.MaxZstdWindow)); err == nil {
			defer d.Close()
			r = d
		}
	default:
		return nil, fmt.Errorf("unsupported %s", name)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	tr := tar.NewReader(&capReader{r: r, n: maxControlTar})
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("%s has no control file", name)
		}
		if hdr.Name != "./control" && hdr.Name != "control" {
			continue
		}
		if hdr.Size > maxControl {
			return nil, errors.New("the control file is too large")
		}
		var ps []paragraph
		if err := readParagraphs(io.LimitReader(tr, maxControl), func(p paragraph) error { ps = append(ps, p); return nil }); err != nil {
			return nil, err
		}
		if len(ps) != 1 {
			return nil, errors.New("the control file must hold one paragraph")
		}
		return ps[0], nil
	}
}
