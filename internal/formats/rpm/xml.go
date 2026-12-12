// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	nsCommon    = "http://linux.duke.edu/metadata/common"
	nsRPM       = "http://linux.duke.edu/metadata/rpm"
	nsFilelists = "http://linux.duke.edu/metadata/filelists"
	nsOther     = "http://linux.duke.edu/metadata/other"
	nsRepo      = "http://linux.duke.edu/metadata/repo"
	xmlHeader   = `<?xml version="1.0" encoding="UTF-8"?>` + "\n"
)

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func attr(name, v string) string { return " " + name + `="` + esc(v) + `"` }

// primaryRoot, filelistsRoot and otherRoot open the three metadata documents.
func primaryRoot(n int) string {
	return xmlHeader + `<metadata xmlns="` + nsCommon + `" xmlns:rpm="` + nsRPM + `" packages="` + strconv.Itoa(n) + `">` + "\n"
}

func filelistsRoot(n int) string {
	return xmlHeader + `<filelists xmlns="` + nsFilelists + `" packages="` + strconv.Itoa(n) + `">` + "\n"
}

func otherRoot(n int) string {
	return xmlHeader + `<otherdata xmlns="` + nsOther + `" packages="` + strconv.Itoa(n) + `">` + "\n"
}

// local is a stored package, as the generated metadata lists it.
type local struct {
	meta   *pkgMeta
	pkgid  string // hex SHA-256 of the package
	size   int64
	href   string // relative to the generated directory
	mtime  int64
	digest string
}

func writeDeps(b *bytes.Buffer, el string, ds []dep) {
	if len(ds) == 0 {
		return
	}
	b.WriteString("    <rpm:" + el + ">\n")
	for _, d := range ds {
		b.WriteString("      <rpm:entry" + attr("name", d.Name))
		if d.Flags != "" {
			b.WriteString(attr("flags", d.Flags) + attr("epoch", d.Epoch) + attr("ver", d.Ver))
			if d.Rel != "" {
				b.WriteString(attr("rel", d.Rel))
			}
		}
		if d.Pre {
			b.WriteString(` pre="1"`)
		}
		b.WriteString("/>\n")
	}
	b.WriteString("    </rpm:" + el + ">\n")
}

func (l *local) version() string {
	m := l.meta
	return "<version" + attr("epoch", m.Epoch) + attr("ver", m.Version) + attr("rel", m.Release) + "/>"
}

// writePrimary writes a package's primary.xml entry.
func (l *local) writePrimary(b *bytes.Buffer) {
	m := l.meta
	b.WriteString(`<package type="rpm">` + "\n")
	b.WriteString("  <name>" + esc(m.Name) + "</name>\n  <arch>" + esc(m.Arch) + "</arch>\n  " + l.version() + "\n")
	b.WriteString(`  <checksum type="sha256" pkgid="YES">` + l.pkgid + "</checksum>\n")
	b.WriteString("  <summary>" + esc(m.Summary) + "</summary>\n  <description>" + esc(m.Description) + "</description>\n")
	b.WriteString("  <packager>" + esc(m.Packager) + "</packager>\n  <url>" + esc(m.URL) + "</url>\n")
	b.WriteString("  <time" + attr("file", strconv.FormatInt(l.mtime, 10)) + attr("build", strconv.FormatInt(m.BuildTime, 10)) + "/>\n")
	b.WriteString("  <size" + attr("package", strconv.FormatInt(l.size, 10)) + attr("installed", strconv.FormatInt(m.Installed, 10)) +
		attr("archive", strconv.FormatInt(m.Archive, 10)) + "/>\n")
	b.WriteString("  <location" + attr("href", l.href) + "/>\n  <format>\n")
	b.WriteString("    <rpm:license>" + esc(m.License) + "</rpm:license>\n    <rpm:vendor>" + esc(m.Vendor) + "</rpm:vendor>\n")
	b.WriteString("    <rpm:group>" + esc(m.Group) + "</rpm:group>\n    <rpm:buildhost>" + esc(m.BuildHost) + "</rpm:buildhost>\n")
	b.WriteString("    <rpm:sourcerpm>" + esc(m.SourceRPM) + "</rpm:sourcerpm>\n")
	b.WriteString("    <rpm:header-range" + attr("start", strconv.FormatInt(m.HeaderStart, 10)) + attr("end", strconv.FormatInt(m.HeaderEnd, 10)) + "/>\n")
	writeDeps(b, "provides", m.Provides)
	writeDeps(b, "requires", m.Requires)
	writeDeps(b, "conflicts", m.Conflicts)
	writeDeps(b, "obsoletes", m.Obsoletes)
	writeDeps(b, "suggests", m.Suggests)
	writeDeps(b, "enhances", m.Enhances)
	writeDeps(b, "recommends", m.Recommends)
	writeDeps(b, "supplements", m.Supplements)
	for _, f := range m.Files {
		if primaryFile(f.Path) {
			writeFile(b, "    ", f)
		}
	}
	b.WriteString("  </format>\n</package>\n")
}

func writeFile(b *bytes.Buffer, indent string, f file) {
	b.WriteString(indent + "<file")
	if f.Type != "" {
		b.WriteString(attr("type", f.Type))
	}
	b.WriteString(">" + esc(f.Path) + "</file>\n")
}

func (l *local) pkgAttrs() string {
	return "<package" + attr("pkgid", l.pkgid) + attr("name", l.meta.Name) + attr("arch", l.meta.Arch) + ">\n  " + l.version() + "\n"
}

// writeFilelists writes a package's filelists.xml entry.
func (l *local) writeFilelists(b *bytes.Buffer) {
	b.WriteString(l.pkgAttrs())
	for _, f := range l.meta.Files {
		writeFile(b, "  ", f)
	}
	b.WriteString("</package>\n")
}

// writeOther writes a package's other.xml entry.
func (l *local) writeOther(b *bytes.Buffer) {
	b.WriteString(l.pkgAttrs())
	for _, c := range l.meta.Changelogs {
		b.WriteString("  <changelog" + attr("author", c.Author) + attr("date", strconv.FormatInt(c.Date, 10)) + ">" + esc(c.Text) + "</changelog>\n")
	}
	b.WriteString("</package>\n")
}

// upstreamPkg is a package entry of an upstream primary.xml: what the server needs of it, and its raw contents
// to copy into a merged primary.xml.
type upstreamPkg struct {
	Name    string `xml:"name"`
	Arch    string `xml:"arch"`
	Version struct {
		Epoch string `xml:"epoch,attr"`
		Ver   string `xml:"ver,attr"`
		Rel   string `xml:"rel,attr"`
	} `xml:"version"`
	Checksum struct {
		Type  string `xml:"type,attr"`
		Value string `xml:",chardata"`
	} `xml:"checksum"`
	Size struct {
		Package int64 `xml:"package,attr"`
	} `xml:"size"`
	Location struct {
		Href string `xml:"href,attr"`
		Base string `xml:"base,attr"`
	} `xml:"location"`
	// SourceRPM is the source package's file name (rpm:sourcerpm).
	SourceRPM string `xml:"format>sourcerpm"`
	Provides  []struct {
		Name string `xml:"name,attr"`
	} `xml:"format>provides>entry"`
	Obsoletes []struct {
		Name string `xml:"name,attr"`
	} `xml:"format>obsoletes>entry"`
	Inner []byte `xml:",innerxml"`
}

// names returns the names dnf could pick an upstream package for: its name, what it provides and what it
// obsoletes (dependency confusion: any of them hosted locally hides it).
func (p *upstreamPkg) names() []string {
	out := []string{p.Name}
	for _, d := range p.Provides {
		out = append(out, d.Name)
	}
	for _, d := range p.Obsoletes {
		out = append(out, d.Name)
	}
	return out
}

// pkgRef is a filelists.xml or other.xml package entry: its package's id and its raw contents.
type pkgRef struct {
	Pkgid string `xml:"pkgid,attr"`
	Name  string `xml:"name,attr"`
	Arch  string `xml:"arch,attr"`
	Inner []byte `xml:",innerxml"`
}

// maxElement caps one <package> element of upstream metadata.
const maxElement = 64 << 20

// elementLimit fails a read once more than maxElement bytes have been read since the last mark.
type elementLimit struct {
	r    io.Reader
	n    int64
	mark bool
}

func (l *elementLimit) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.mark {
		if l.n += int64(n); l.n > maxElement {
			return n, errors.New("a package entry is too large")
		}
	}
	return n, err
}

// eachPackage decodes the <package> elements directly below a metadata document's root, in order.
func eachPackage[T any](r io.Reader, fn func(*T) error) error {
	lim := &elementLimit{r: r}
	d := xml.NewDecoder(lim)
	depth := 0
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			if depth != 0 {
				return errors.New("truncated metadata")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid metadata: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 1 && t.Name.Local == "package" {
				v := new(T)
				lim.n, lim.mark = 0, true
				err := d.DecodeElement(v, &t)
				lim.mark = false
				if err != nil {
					return fmt.Errorf("invalid metadata: %w", err)
				}
				if err := fn(v); err != nil {
					return err
				}
				continue
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
}

// repomd is a repomd.xml: its data files by type.
type repomd struct {
	Revision string     `xml:"revision"`
	Data     []repoData `xml:"data"`
}

type repoData struct {
	Type     string `xml:"type,attr"`
	Checksum struct {
		Type  string `xml:"type,attr"`
		Value string `xml:",chardata"`
	} `xml:"checksum"`
	Location struct {
		Href string `xml:"href,attr"`
	} `xml:"location"`
	Timestamp int64 `xml:"timestamp"`
	Size      int64 `xml:"size"`
}

func parseRepomd(b []byte) (*repomd, error) {
	var m repomd
	if err := xml.Unmarshal(b, &m); err != nil { // #nosec G709 -- a size-capped repomd.xml into a plain struct; encoding/xml expands no entities
		return nil, fmt.Errorf("invalid repomd.xml: %w", err)
	}
	return &m, nil
}

// data returns the repomd's file of a type.
func (m *repomd) data(typ string) (repoData, bool) {
	for _, d := range m.Data {
		if d.Type == typ {
			return d, true
		}
	}
	return repoData{}, false
}

// file returns the repomd's entry for a file below repodata/ (by its location).
func (m *repomd) file(name string) (repoData, bool) {
	for _, d := range m.Data {
		if d.Location.Href == "repodata/"+name {
			return d, true
		}
	}
	return repoData{}, false
}
