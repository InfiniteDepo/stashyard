// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha1" // #nosec G505 -- apk names packages by the SHA-1 of their control section (Q1 checksums)
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"strings"
)

const (
	// maxSegment caps an unpacked signature or control section, and maxPKGINFO a .PKGINFO file.
	maxSegment = 16 << 20
	maxPKGINFO = 1 << 20
	// maxIndexLine caps a line of an APKINDEX.
	maxIndexLine = 1 << 20
)

var (
	// nameRE and versionRE accept apk package names and versions (apk-tools' version format: 1.2.3_rc1-r0).
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
	versionRE = regexp.MustCompile(`^[0-9][A-Za-z0-9._+~]{0,63}-r[0-9]{1,9}$`)
	archRE    = regexp.MustCompile(`^[a-z0-9_]{1,31}$`)
)

// field is a line of an APKINDEX entry: a one-letter key and its value.
type field struct {
	K string `json:"k"`
	V string `json:"v"`
}

// entry is an APKINDEX entry (a package), in its fields' order.
type entry []field

func (e entry) get(k string) string {
	for _, f := range e {
		if f.K == k {
			return f.V
		}
	}
	return ""
}

func (e entry) write(b *bytes.Buffer) {
	for _, f := range e {
		b.WriteString(f.K)
		b.WriteByte(':')
		b.WriteString(f.V)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
}

// fileName is a package's file name in a repository: <name>-<version>.apk.
func fileName(name, version string) string { return name + "-" + version + ".apk" }

// splitFile splits a package file name into its name and version (versions hold no dash before -r<N>).
func splitFile(file string) (name, version string, ok bool) {
	base, ok := strings.CutSuffix(file, ".apk")
	if !ok {
		return "", "", false
	}
	i := strings.LastIndex(base, "-r")
	if i < 0 {
		return "", "", false
	}
	j := strings.LastIndex(base[:i], "-")
	if j <= 0 {
		return "", "", false
	}
	name, version = base[:j], base[j+1:]
	return name, version, nameRE.MatchString(name) && versionRE.MatchString(version)
}

// countingReader feeds the bytes read through it to the current hash, so that each gzip member of a package can
// be hashed as it is read. It implements io.ByteReader, so gzip and flate read no further than a member's end.
type countingReader struct {
	r *bufio.Reader
	h hash.Hash
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.h != nil {
		c.h.Write(p[:n])
	}
	return n, err
}

func (c *countingReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil && c.h != nil {
		c.h.Write([]byte{b})
	}
	return b, err
}

// capped fails once more than n bytes are read through it.
type capped struct {
	r io.Reader
	n int64
}

func (c *capped) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, errors.New("too large unpacked")
	}
	return n, err
}

// pkgInfo is what a package says about itself: its .PKGINFO and the checksum apk knows it by.
type pkgInfo struct {
	info     map[string][]string // .PKGINFO keys and values, in order of appearance
	order    []string
	checksum string // Q1 + base64(SHA-1 of the control section's gzip member)
	dataHash string // hex SHA-256 of the data section as stored (what .PKGINFO's datahash names)
}

func (p *pkgInfo) get(k string) string {
	if vs := p.info[k]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

// readPackage reads an apk v2 package: gzip members holding an optional signature tar, the control tar (with
// .PKGINFO) and the data tar. The checksum covers the control member as stored, as apk-tools computes it.
func readPackage(r io.Reader) (*pkgInfo, error) {
	cr := &countingReader{r: bufio.NewReaderSize(r, 64<<10)}
	left := int64(maxSegment) // shared by the signature and control sections
	for member := 0; member < 2; member++ {
		sum := sha1.New() // #nosec G401 -- see the import
		cr.h = sum
		zr, err := gzip.NewReader(cr)
		if err != nil {
			return nil, errors.New("not an apk package (no gzip member)")
		}
		zr.Multistream(false)
		c := &capped{r: zr, n: left}
		tr := tar.NewReader(c)
		var info *pkgInfo
		signature := false
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break // sections other than the last have no end-of-archive blocks
			}
			if err != nil {
				return nil, fmt.Errorf("invalid package section: %w", err)
			}
			switch {
			case strings.HasPrefix(hdr.Name, ".SIGN."):
				signature = true
			case hdr.Name == ".PKGINFO":
				if hdr.Size > maxPKGINFO {
					return nil, errors.New(".PKGINFO is too large")
				}
				if info, err = parsePKGINFO(io.LimitReader(tr, maxPKGINFO)); err != nil {
					return nil, err
				}
			}
		}
		// Drain the member to its end, so that the hash covers it whole (trailer included).
		// Drain the member to its end, within the budget: a control section holds a few small files.
		if _, err := io.Copy(io.Discard, c); err != nil {
			return nil, fmt.Errorf("invalid package section: %w", err)
		}
		left = c.n
		if info != nil {
			info.checksum = "Q1" + base64.StdEncoding.EncodeToString(sum.Sum(nil))
			// The rest is the data section, which .PKGINFO's datahash names.
			data := sha256.New()
			cr.h = data
			if _, err := io.Copy(io.Discard, cr); err != nil {
				return nil, err
			}
			cr.h = nil
			info.dataHash = hex.EncodeToString(data.Sum(nil))
			return info, nil
		}
		if !signature {
			break
		}
	}
	return nil, errors.New("the package has no .PKGINFO")
}

func parsePKGINFO(r io.Reader) (*pkgInfo, error) {
	p := &pkgInfo{info: map[string][]string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxPKGINFO)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid .PKGINFO line %q", truncate(line, 80))
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if _, seen := p.info[k]; !seen {
			p.order = append(p.order, k)
		}
		p.info[k] = append(p.info[k], v)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !nameRE.MatchString(p.get("pkgname")) || !versionRE.MatchString(p.get("pkgver")) || !archRE.MatchString(p.get("arch")) {
		return nil, fmt.Errorf(".PKGINFO needs a valid pkgname, pkgver (1.2.3-r0) and arch (got %q %q %q)",
			p.get("pkgname"), p.get("pkgver"), p.get("arch"))
	}
	return p, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// indexEntry is a package's APKINDEX entry, from its .PKGINFO, checksum and size.
func indexEntry(p *pkgInfo, size int64) entry {
	e := entry{{"C", p.checksum}, {"P", p.get("pkgname")}, {"V", p.get("pkgver")}, {"A", p.get("arch")},
		{"S", fmt.Sprint(size)}}
	add := func(k, v string) {
		if v != "" && !strings.ContainsAny(v, "\n\r") {
			e = append(e, field{k, v})
		}
	}
	add("I", p.get("size"))
	add("T", p.get("pkgdesc"))
	add("U", p.get("url"))
	add("L", p.get("license"))
	add("o", p.get("origin"))
	add("m", p.get("maintainer"))
	add("t", p.get("builddate"))
	add("c", p.get("commit"))
	add("k", p.get("provider_priority"))
	add("D", strings.Join(p.info["depend"], " "))
	add("p", strings.Join(p.info["provides"], " "))
	add("i", strings.Join(p.info["install_if"], " "))
	add("r", strings.Join(p.info["replaces"], " "))
	return e
}

// readIndex calls fn for each entry of an APKINDEX file.
func readIndex(r io.Reader, fn func(entry) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxIndexLine)
	var e entry
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if len(e) > 0 {
				if err := fn(e); err != nil {
					return err
				}
				e = nil
			}
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			return fmt.Errorf("invalid APKINDEX line %q", truncate(line, 80))
		}
		e = append(e, field{line[:1], line[2:]})
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(e) > 0 {
		return fn(e)
	}
	return nil
}

// names returns the package names an entry claims: its own, and those it provides (p:so:libc.musl... are kept as
// written; only plain names matter for dependency confusion).
func names(e entry) []string {
	out := []string{e.get("P")}
	for _, p := range strings.Fields(e.get("p")) {
		n, _, _ := strings.Cut(p, "=")
		out = append(out, n)
	}
	return out
}

// hostedNames returns the names a local package claims for dependency-confusion hiding: its own name and its plain
// provides. Generated provides (so:, cmd:, pc:) name shared libraries, commands and pkg-config modules that many
// packages carry, so they would hide unrelated upstream packages.
func hostedNames(e entry) []string {
	var out []string
	for _, n := range names(e) {
		if n != "" && !strings.HasPrefix(n, "so:") && !strings.HasPrefix(n, "cmd:") && !strings.HasPrefix(n, "pc:") {
			out = append(out, n)
		}
	}
	return out
}

// claimedNames returns the names an upstream entry could stand in for: its name, provides and replaces (r:).
func claimedNames(e entry) []string {
	out := names(e)
	for _, r := range strings.Fields(e.get("r")) {
		n, _, _ := strings.Cut(r, "=")
		out = append(out, n)
	}
	return out
}
