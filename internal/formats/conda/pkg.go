// SPDX-License-Identifier: Apache-2.0

package conda

import (
	"archive/tar"
	"bufio"
	"compress/bzip2"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	maxIndexJSON = 1 << 20  // info/index.json
	maxInfoScan  = 1 << 30  // bytes unpacked while looking for info/index.json
	maxZipName   = 1 << 10  // a .conda member's name
	maxInfoTar   = 64 << 20 // a .conda's info tarball unpacked
)

var (
	nameRE    = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]{0,127}$`)
	versionRE = regexp.MustCompile(`^[A-Za-z0-9_.+!*]{1,64}$`)
	buildRE   = regexp.MustCompile(`^[A-Za-z0-9_.+]{1,128}$`)
	subdirRE  = regexp.MustCompile(`^(noarch|[a-z0-9]+-[a-z0-9_]+)$`)
)

// extOf returns a package file's extension (.tar.bz2 or .conda), or "".
func extOf(file string) string {
	switch {
	case strings.HasSuffix(file, ".tar.bz2"):
		return ".tar.bz2"
	case strings.HasSuffix(file, ".conda"):
		return ".conda"
	}
	return ""
}

// splitFile splits a package file name (<name>-<version>-<build>.<ext>) into its parts.
func splitFile(file string) (name, version, build, ext string, ok bool) {
	ext = extOf(file)
	if ext == "" {
		return "", "", "", "", false
	}
	base := strings.TrimSuffix(file, ext)
	i := strings.LastIndex(base, "-")
	if i < 0 {
		return "", "", "", "", false
	}
	base, build = base[:i], base[i+1:]
	j := strings.LastIndex(base, "-")
	if j <= 0 {
		return "", "", "", "", false
	}
	name, version = base[:j], base[j+1:]
	return name, version, build, ext, nameRE.MatchString(name) && versionRE.MatchString(version) && buildRE.MatchString(build)
}

// indexJSON is what the server needs of a package's info/index.json (the whole document becomes its record).
type indexJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Build   string `json:"build"`
	Subdir  string `json:"subdir"`
}

// readIndexJSON reads a package's info/index.json, from a .tar.bz2 or a .conda.
func readIndexJSON(r io.Reader, ext string) (map[string]any, *indexJSON, error) {
	var raw []byte
	var err error
	switch ext {
	case ".tar.bz2":
		raw, err = indexFromTar(&capReader{r: bzip2.NewReader(bufio.NewReader(r)), n: maxInfoScan})
	case ".conda":
		raw, err = indexFromConda(bufio.NewReader(r))
	default:
		err = errors.New("a package is a .tar.bz2 or a .conda")
	}
	if err != nil {
		return nil, nil, err
	}
	var doc map[string]any
	var idx indexJSON
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(raw, &idx) != nil {
		return nil, nil, errors.New("info/index.json is not a JSON object")
	}
	if !nameRE.MatchString(idx.Name) || !versionRE.MatchString(idx.Version) || !buildRE.MatchString(idx.Build) || !subdirRE.MatchString(idx.Subdir) {
		return nil, nil, fmt.Errorf("info/index.json has an invalid name, version, build or subdir (%q %q %q %q)", idx.Name, idx.Version, idx.Build, idx.Subdir)
	}
	return doc, &idx, nil
}

// indexFromTar finds info/index.json in a tar stream.
func indexFromTar(r io.Reader) ([]byte, error) {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the package has no info/index.json")
		}
		if err != nil {
			return nil, fmt.Errorf("invalid package: %w", err)
		}
		if strings.TrimPrefix(hdr.Name, "./") == "info/index.json" {
			if hdr.Size > maxIndexJSON {
				return nil, errors.New("info/index.json is too large")
			}
			return io.ReadAll(io.LimitReader(tr, maxIndexJSON))
		}
	}
}

// indexFromConda finds info/index.json in a .conda: a zip whose info-<name>.tar.zst member holds it. The zip is
// read as a stream of local file headers, as conda-package-handling writes it (stored members with sizes).
func indexFromConda(r *bufio.Reader) ([]byte, error) {
	for {
		var h [30]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, errors.New("the package has no info tarball")
		}
		if binary.LittleEndian.Uint32(h[0:4]) != 0x04034b50 {
			return nil, errors.New("the package has no info tarball") // the central directory: no more members
		}
		flags, method := binary.LittleEndian.Uint16(h[6:8]), binary.LittleEndian.Uint16(h[8:10])
		size := int64(binary.LittleEndian.Uint32(h[18:22]))
		nameLen, extraLen := int64(binary.LittleEndian.Uint16(h[26:28])), int64(binary.LittleEndian.Uint16(h[28:30]))
		if flags&0x8 != 0 || nameLen > maxZipName {
			return nil, errors.New("unsupported .conda layout (data descriptors)")
		}
		name := make([]byte, nameLen)
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, errors.New("truncated package")
		}
		if _, err := io.CopyN(io.Discard, r, extraLen); err != nil {
			return nil, errors.New("truncated package")
		}
		body := io.LimitReader(r, size)
		if n := string(name); strings.HasPrefix(n, "info-") && strings.HasSuffix(n, ".tar.zst") {
			if method != 0 {
				return nil, errors.New("unsupported .conda layout (a compressed info member)")
			}
			d, err := zstd.NewReader(body, zstd.WithDecoderMaxMemory(maxInfoTar))
			if err != nil {
				return nil, err
			}
			defer d.Close()
			return indexFromTar(&capReader{r: d, n: maxInfoTar})
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			return nil, errors.New("truncated package")
		}
	}
}

// capReader fails once more than n bytes are read through it.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, errors.New("too large unpacked")
	}
	return n, err
}
