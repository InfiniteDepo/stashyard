// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	leadSize     = 96
	maxSigHeader = 16 << 20 // a signature header's data
	maxHeader    = 64 << 20 // a main header's data
	maxEntries   = 1 << 16  // index entries of a header
	maxFiles     = 1 << 20  // files of a package recorded in its metadata
	maxChangelog = 10       // changelog entries kept (the newest), as createrepo does by default
)

// RPM header tags (rpmtag.h).
const (
	tagSigSHA256        = 273
	tagName             = 1000
	tagVersion          = 1001
	tagRelease          = 1002
	tagEpoch            = 1003
	tagSummary          = 1004
	tagDescription      = 1005
	tagBuildTime        = 1006
	tagBuildHost        = 1007
	tagSize             = 1009
	tagVendor           = 1011
	tagLicense          = 1014
	tagPackager         = 1015
	tagGroup            = 1016
	tagURL              = 1020
	tagArch             = 1022
	tagOldFilenames     = 1027
	tagFileModes        = 1030
	tagFileFlags        = 1037
	tagSourceRPM        = 1044
	tagArchiveSize      = 1046
	tagProvideName      = 1047
	tagRequireFlags     = 1048
	tagRequireName      = 1049
	tagRequireVersion   = 1050
	tagConflictFlags    = 1053
	tagConflictName     = 1054
	tagConflictVersion  = 1055
	tagChangelogTime    = 1080
	tagChangelogName    = 1081
	tagChangelogText    = 1082
	tagObsoleteName     = 1090
	tagProvideFlags     = 1112
	tagProvideVersion   = 1113
	tagObsoleteFlags    = 1114
	tagObsoleteVersion  = 1115
	tagDirIndexes       = 1116
	tagBaseNames        = 1117
	tagDirNames         = 1118
	tagLongSize         = 5009
	tagRecommendName    = 5046
	tagRecommendVersion = 5047
	tagRecommendFlags   = 5048
	tagSuggestName      = 5049
	tagSuggestVersion   = 5050
	tagSuggestFlags     = 5051
	tagSupplementName   = 5052
	tagSupplementVer    = 5053
	tagSupplementFlags  = 5054
	tagEnhanceName      = 5055
	tagEnhanceVersion   = 5056
	tagEnhanceFlags     = 5057
	tagPayloadDigest    = 5092
	tagPayloadDigestAlg = 5093
)

// Header data types.
const (
	typeChar        = 1
	typeInt8        = 2
	typeInt16       = 3
	typeInt32       = 4
	typeInt64       = 5
	typeString      = 6
	typeBin         = 7
	typeStringArray = 8
	typeI18NString  = 9
)

// Dependency flags (rpmds.h).
const (
	senseLess       = 1 << 1
	senseGreater    = 1 << 2
	senseEqual      = 1 << 3
	sensePrereq     = 1 << 6
	senseScriptPre  = 1 << 9
	senseScriptPost = 1 << 10
	fileGhost       = 1 << 6
)

var (
	// nameRE accepts package names; versionRE and releaseRE their version and release (no dashes).
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9_+][A-Za-z0-9._+-]{0,199}$`)
	versionRE = regexp.MustCompile(`^[A-Za-z0-9._+~^]{1,128}$`)
	archRE    = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	epochRE   = regexp.MustCompile(`^[0-9]{1,10}$`)
)

// dep is a dependency (provides, requires, ...), as primary.xml lists it.
type dep struct {
	Name  string `json:"n"`
	Flags string `json:"f,omitempty"` // EQ, LT, GT, LE, GE
	Epoch string `json:"e,omitempty"`
	Ver   string `json:"v,omitempty"`
	Rel   string `json:"r,omitempty"`
	Pre   bool   `json:"p,omitempty"`
}

// file is a file of a package.
type file struct {
	Path string `json:"p"`
	Type string `json:"t,omitempty"` // dir, ghost, or empty
}

// changelog is a changelog entry.
type changelog struct {
	Author string `json:"a"`
	Date   int64  `json:"d"`
	Text   string `json:"t"`
}

// pkgMeta is what the repository metadata says about a package: read from its header, kept as the artifact's
// metadata, and written into primary, filelists and other.
type pkgMeta struct {
	Name        string      `json:"name"`
	Epoch       string      `json:"epoch"`
	Version     string      `json:"version"`
	Release     string      `json:"release"`
	Arch        string      `json:"arch"`
	Summary     string      `json:"summary,omitempty"`
	Description string      `json:"description,omitempty"`
	Packager    string      `json:"packager,omitempty"`
	URL         string      `json:"url,omitempty"`
	BuildTime   int64       `json:"buildTime,omitempty"`
	Installed   int64       `json:"installed,omitempty"`
	Archive     int64       `json:"archive,omitempty"`
	License     string      `json:"license,omitempty"`
	Vendor      string      `json:"vendor,omitempty"`
	Group       string      `json:"group,omitempty"`
	BuildHost   string      `json:"buildHost,omitempty"`
	SourceRPM   string      `json:"sourceRpm,omitempty"`
	HeaderStart int64       `json:"headerStart"`
	HeaderEnd   int64       `json:"headerEnd"`
	Provides    []dep       `json:"provides,omitempty"`
	Requires    []dep       `json:"requires,omitempty"`
	Conflicts   []dep       `json:"conflicts,omitempty"`
	Obsoletes   []dep       `json:"obsoletes,omitempty"`
	Recommends  []dep       `json:"recommends,omitempty"`
	Suggests    []dep       `json:"suggests,omitempty"`
	Supplements []dep       `json:"supplements,omitempty"`
	Enhances    []dep       `json:"enhances,omitempty"`
	Files       []file      `json:"files,omitempty"`
	Changelogs  []changelog `json:"changelogs,omitempty"`
}

// fileName is a package's file name in a repository: <name>-<version>-<release>.<arch>.rpm (no epoch).
func (m *pkgMeta) fileName() string {
	return m.Name + "-" + m.Version + "-" + m.Release + "." + m.Arch + ".rpm"
}

// splitFile splits a package file name into its name, version, release and architecture.
func splitFile(f string) (name, version, release, arch string, ok bool) {
	base, ok := strings.CutSuffix(f, ".rpm")
	if !ok {
		return "", "", "", "", false
	}
	i := strings.LastIndex(base, ".")
	if i < 0 {
		return "", "", "", "", false
	}
	base, arch = base[:i], base[i+1:]
	j := strings.LastIndex(base, "-")
	if j < 0 {
		return "", "", "", "", false
	}
	base, release = base[:j], base[j+1:]
	k := strings.LastIndex(base, "-")
	if k <= 0 {
		return "", "", "", "", false
	}
	name, version = base[:k], base[k+1:]
	ok = nameRE.MatchString(name) && versionRE.MatchString(version) && versionRE.MatchString(release) && archRE.MatchString(arch)
	return name, version, release, arch, ok
}

// header is a parsed RPM header: its index entries and data store.
type header struct {
	entries map[uint32]indexEntry
	data    []byte
	raw     []byte // the whole header as stored (magic to the end of the data), for its digest
}

type indexEntry struct {
	typ, offset, count uint32
}

// readHeader reads a header structure (magic, index, data) of at most maxData bytes of data.
func readHeader(r io.Reader, maxData int) (*header, error) {
	var intro [16]byte
	if _, err := io.ReadFull(r, intro[:]); err != nil {
		return nil, errors.New("truncated header")
	}
	if !bytes.Equal(intro[:4], []byte{0x8e, 0xad, 0xe8, 0x01}) {
		return nil, errors.New("bad header magic")
	}
	n := binary.BigEndian.Uint32(intro[8:12])
	size := binary.BigEndian.Uint32(intro[12:16])
	if n == 0 || n > maxEntries || uint64(size) > uint64(maxData) { // #nosec G115 -- maxData is a small positive constant
		return nil, errors.New("header too large")
	}
	raw := make([]byte, 16+int(n)*16+int(size))
	copy(raw, intro[:])
	if _, err := io.ReadFull(r, raw[16:]); err != nil {
		return nil, errors.New("truncated header")
	}
	h := &header{entries: make(map[uint32]indexEntry, n), data: raw[16+int(n)*16:], raw: raw}
	for i := 0; i < int(n); i++ {
		e := raw[16+i*16 : 32+i*16]
		tag := binary.BigEndian.Uint32(e[0:4])
		ie := indexEntry{typ: binary.BigEndian.Uint32(e[4:8]), offset: binary.BigEndian.Uint32(e[8:12]),
			count: binary.BigEndian.Uint32(e[12:16])}
		if uint64(ie.offset) > uint64(len(h.data)) || uint64(ie.count) > uint64(len(h.data))+1 {
			return nil, fmt.Errorf("bad header entry for tag %d", tag)
		}
		h.entries[tag] = ie
	}
	return h, nil
}

// strings returns a string, string array or I18N string tag's values.
func (h *header) strings(tag uint32) []string {
	e, ok := h.entries[tag]
	if !ok || (e.typ != typeString && e.typ != typeStringArray && e.typ != typeI18NString) {
		return nil
	}
	count := min(int(e.count), maxFiles)
	if e.typ == typeString {
		count = 1
	}
	out := make([]string, 0, min(count, 4096))
	d := h.data[e.offset:]
	for i := 0; i < count; i++ {
		j := bytes.IndexByte(d, 0)
		if j < 0 {
			return out
		}
		out = append(out, string(d[:j]))
		d = d[j+1:]
	}
	return out
}

// str returns a string tag's (first) value.
func (h *header) str(tag uint32) string {
	e, ok := h.entries[tag]
	if !ok || (e.typ != typeString && e.typ != typeStringArray && e.typ != typeI18NString) || e.count == 0 {
		return ""
	}
	d := h.data[e.offset:]
	if j := bytes.IndexByte(d, 0); j >= 0 {
		return string(d[:j])
	}
	return ""
}

// ints returns an integer tag's values (8 to 64 bits).
func (h *header) ints(tag uint32) []int64 {
	e, ok := h.entries[tag]
	if !ok {
		return nil
	}
	size := map[uint32]int{typeChar: 1, typeInt8: 1, typeInt16: 2, typeInt32: 4, typeInt64: 8}[e.typ]
	if size == 0 || uint64(e.offset)+uint64(e.count)*uint64(size) > uint64(len(h.data)) { // #nosec G115 -- size is 1 to 8
		return nil
	}
	out := make([]int64, e.count)
	d := h.data[e.offset:]
	for i := range out {
		switch size {
		case 1:
			out[i] = int64(d[i])
		case 2:
			out[i] = int64(binary.BigEndian.Uint16(d[i*2:]))
		case 4:
			out[i] = int64(binary.BigEndian.Uint32(d[i*4:]))
		case 8:
			out[i] = int64(binary.BigEndian.Uint64(d[i*8:])) // #nosec G115 -- read as rpm reads it (sizes fit)
		}
	}
	return out
}

func (h *header) int(tag uint32) (int64, bool) {
	if v := h.ints(tag); len(v) > 0 {
		return v[0], true
	}
	return 0, false
}

// countingReader counts the bytes read through it and feeds them to an optional writer (a hash).
type countingReader struct {
	r io.Reader
	n int64
	w io.Writer
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.w != nil {
		_, _ = c.w.Write(p[:n])
	}
	return n, err
}

// readPackage reads an RPM package: its lead, signature header and main header, checks the header against the
// signature's SHA-256 and the payload against the header's payload digest (when the package has them), and
// returns what the repository metadata needs.
func readPackage(r io.Reader) (*pkgMeta, error) {
	cr := &countingReader{r: bufio.NewReaderSize(r, 64<<10)}
	var lead [leadSize]byte
	if _, err := io.ReadFull(cr, lead[:]); err != nil || !bytes.Equal(lead[:4], []byte{0xed, 0xab, 0xee, 0xdb}) {
		return nil, errors.New("not an RPM package")
	}
	sig, err := readHeader(cr, maxSigHeader)
	if err != nil {
		return nil, fmt.Errorf("signature header: %w", err)
	}
	if pad := (8 - cr.n%8) % 8; pad > 0 {
		if _, err := io.CopyN(io.Discard, cr, pad); err != nil {
			return nil, errors.New("truncated package")
		}
	}
	start := cr.n
	h, err := readHeader(cr, maxHeader)
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	end := cr.n
	if want := sig.str(tagSigSHA256); want != "" {
		sum := sha256.Sum256(h.raw)
		if !strings.EqualFold(want, hex.EncodeToString(sum[:])) {
			return nil, errors.New("the header does not match the signature header's SHA-256")
		}
	}
	if want := h.strings(tagPayloadDigest); len(want) > 0 {
		alg, ok := h.int(tagPayloadDigestAlg)
		if !ok || alg == 8 { // PGPHASHALGO_SHA256, the default
			d := sha256.New()
			if _, err := io.Copy(d, cr); err != nil {
				return nil, err
			}
			if !strings.EqualFold(want[0], hex.EncodeToString(d.Sum(nil))) {
				return nil, errors.New("the payload does not match the header's payload digest")
			}
		}
	}
	m, err := metaOf(h)
	if err != nil {
		return nil, err
	}
	m.HeaderStart, m.HeaderEnd = start, end
	return m, nil
}

// metaOf takes a package's metadata from its header.
func metaOf(h *header) (*pkgMeta, error) {
	m := &pkgMeta{Name: h.str(tagName), Version: h.str(tagVersion), Release: h.str(tagRelease), Arch: h.str(tagArch),
		Summary: h.str(tagSummary), Description: h.str(tagDescription), Packager: h.str(tagPackager), URL: h.str(tagURL),
		License: h.str(tagLicense), Vendor: h.str(tagVendor), Group: h.str(tagGroup), BuildHost: h.str(tagBuildHost),
		SourceRPM: h.str(tagSourceRPM), Epoch: "0"}
	if e, ok := h.int(tagEpoch); ok {
		m.Epoch = strconv.FormatInt(e, 10)
	}
	if m.SourceRPM == "" {
		m.Arch = "src" // a source package
	}
	if !nameRE.MatchString(m.Name) || !versionRE.MatchString(m.Version) || !versionRE.MatchString(m.Release) || !archRE.MatchString(m.Arch) {
		return nil, fmt.Errorf("the package's name, version, release or architecture is invalid (%q %q %q %q)", m.Name, m.Version, m.Release, m.Arch)
	}
	m.BuildTime, _ = h.int(tagBuildTime)
	if v, ok := h.int(tagLongSize); ok {
		m.Installed = v
	} else {
		m.Installed, _ = h.int(tagSize)
	}
	m.Archive, _ = h.int(tagArchiveSize)
	m.Provides = deps(h, tagProvideName, tagProvideFlags, tagProvideVersion, false)
	m.Requires = deps(h, tagRequireName, tagRequireFlags, tagRequireVersion, true)
	m.Conflicts = deps(h, tagConflictName, tagConflictFlags, tagConflictVersion, false)
	m.Obsoletes = deps(h, tagObsoleteName, tagObsoleteFlags, tagObsoleteVersion, false)
	m.Recommends = deps(h, tagRecommendName, tagRecommendFlags, tagRecommendVersion, false)
	m.Suggests = deps(h, tagSuggestName, tagSuggestFlags, tagSuggestVersion, false)
	m.Supplements = deps(h, tagSupplementName, tagSupplementFlags, tagSupplementVer, false)
	m.Enhances = deps(h, tagEnhanceName, tagEnhanceFlags, tagEnhanceVersion, false)

	for _, t := range []uint32{tagBaseNames, tagOldFilenames} {
		if e, ok := h.entries[t]; ok && e.count > maxFiles {
			return nil, errors.New("the package has too many files")
		}
	}
	var paths []string
	if base := h.strings(tagBaseNames); len(base) > 0 {
		dirs, idx := h.strings(tagDirNames), h.ints(tagDirIndexes)
		for i, b := range base {
			if i >= len(idx) || idx[i] < 0 || int(idx[i]) >= len(dirs) {
				return nil, errors.New("the package's file list is invalid")
			}
			paths = append(paths, dirs[idx[i]]+b)
		}
	} else {
		paths = h.strings(tagOldFilenames)
	}
	if len(paths) > maxFiles {
		return nil, errors.New("the package has too many files")
	}
	modes, flags := h.ints(tagFileModes), h.ints(tagFileFlags)
	for i, p := range paths {
		f := file{Path: p}
		switch {
		case i < len(flags) && flags[i]&fileGhost != 0:
			f.Type = "ghost"
		case i < len(modes) && modes[i]&0o170000 == 0o040000:
			f.Type = "dir"
		}
		m.Files = append(m.Files, f)
	}

	times, names, texts := h.ints(tagChangelogTime), h.strings(tagChangelogName), h.strings(tagChangelogText)
	for i := 0; i < len(times) && i < len(names) && i < len(texts) && i < maxChangelog; i++ {
		m.Changelogs = append(m.Changelogs, changelog{Author: names[i], Date: times[i], Text: texts[i]})
	}
	return m, nil
}

// deps reads a dependency list, as createrepo writes it: rpmlib() requirements left out, duplicates removed.
func deps(h *header, nameTag, flagsTag, versionTag uint32, requires bool) []dep {
	names, flags, versions := h.strings(nameTag), h.ints(flagsTag), h.strings(versionTag)
	var out []dep
	seen := map[dep]bool{}
	for i, n := range names {
		if requires && strings.HasPrefix(n, "rpmlib(") {
			continue
		}
		d := dep{Name: n}
		var f int64
		if i < len(flags) {
			f = flags[i]
		}
		d.Flags = map[int64]string{senseLess: "LT", senseGreater: "GT", senseEqual: "EQ",
			senseLess | senseEqual: "LE", senseGreater | senseEqual: "GE"}[f&(senseLess|senseGreater|senseEqual)]
		if d.Flags != "" && i < len(versions) && versions[i] != "" {
			d.Epoch, d.Ver, d.Rel = splitEVR(versions[i])
		}
		if requires && f&(sensePrereq|senseScriptPre|senseScriptPost) != 0 {
			d.Pre = true
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// splitEVR splits [epoch:]version[-release]; the epoch defaults to 0.
func splitEVR(s string) (epoch, version, release string) {
	epoch = "0"
	if e, rest, ok := strings.Cut(s, ":"); ok && epochRE.MatchString(e) {
		epoch, s = e, rest
	}
	version, release, _ = strings.Cut(s, "-")
	return epoch, version, release
}

// primaryFile reports whether primary.xml lists a file (the others are in filelists.xml only), as createrepo
// decides.
func primaryFile(p string) bool {
	return strings.HasPrefix(p, "/etc/") || strings.Contains(p, "bin/") || p == "/usr/lib/sendmail"
}

// hostedNames returns the names a local package claims against remote packages (dependency confusion): its name
// and its plain provides. Generated provides (libfoo.so.1()(64bit), application(...), file paths) are left out:
// they would hide distribution packages that provide the same library or file.
func (m *pkgMeta) hostedNames() []string {
	out := []string{m.Name}
	for _, d := range m.Provides {
		if !strings.Contains(d.Name, "(") && !strings.HasPrefix(d.Name, "/") {
			out = append(out, d.Name)
		}
	}
	return out
}
