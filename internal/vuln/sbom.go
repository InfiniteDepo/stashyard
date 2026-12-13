// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// SBOM formats.
const (
	CycloneDX = "cyclonedx"
	SPDX      = "spdx"
)

// ErrNoMatch means a filtered SBOM selects no artifact.
var ErrNoMatch = fmt.Errorf("%w: no artifact with package coordinates matches", ErrNotFound)

// WriteSBOM writes a software bill of materials of rp's artifacts with package coordinates that f selects (a
// package, one version of it, or one artifact): CycloneDX 1.6 JSON (with known vulnerabilities) or SPDX 2.3 JSON.
//
// The document is written as the artifacts are read, a page at a time, so memory does not grow with the
// repository: only a CycloneDX SBOM's distinct vulnerabilities are kept, and the components each affects go to a
// temporary file once they outgrow a small buffer. The output is what encoding/json would produce for the whole
// document (two-space indent, sorted keys). ErrNoMatch and invalid arguments come before anything is written;
// other errors may come after part of the document is.
func (g *Gate) WriteSBOM(ctx context.Context, w io.Writer, rp *repo.Repository, format string, f ReportFilter) error {
	if format != CycloneDX && format != SPDX {
		return invalid("format must be cyclonedx or spdx")
	}
	f.FailedOnly = false
	// The first page is read before anything is written, and then written itself: no row costs a second query.
	rows, err := g.reportRows(ctx, rp, f)
	if err != nil {
		return err
	}
	subject := ""
	if f.Package != "" || f.Path != "" {
		if rows.empty() {
			return ErrNoMatch
		}
		subject = strings.TrimSpace(f.Package)
		if f.Path != "" {
			subject = f.Path
		}
	}
	now := g.now().UTC().Format(time.RFC3339)
	jw := &jsonWriter{w: w}
	if format == CycloneDX {
		return writeCycloneDX(jw, rp, rows.each, subject, now)
	}
	return writeSPDX(jw, rp, rows.each, subject, now)
}

// jsonWriter writes a JSON document piece by piece, as json.Encoder with SetIndent("", "  ") would write it whole.
// It keeps the first error, and writes nothing after it.
type jsonWriter struct {
	w   io.Writer
	err error
}

func (j *jsonWriter) raw(s string) {
	if j.err == nil {
		_, j.err = io.WriteString(j.w, s)
	}
}

// value writes v as it appears at nesting depth (the document's top-level fields are at depth 1).
func (j *jsonWriter) value(v any, depth int) {
	if j.err != nil {
		return
	}
	b, err := json.MarshalIndent(v, strings.Repeat("  ", depth), "  ")
	if err != nil {
		j.err = err
		return
	}
	_, j.err = j.w.Write(b)
}

// field writes a top-level field (after the first one, with a comma before it).
func (j *jsonWriter) field(key string, v any) {
	j.raw(",\n  " + quote(key) + ": ")
	j.value(v, 1)
}

// array writes the elements of an array at depth 1 (a top-level field's value) one by one: open, then elem for
// each element, then close.
type array struct {
	j     *jsonWriter
	depth int
	n     int
}

func (j *jsonWriter) array(depth int) *array {
	j.raw("[")
	return &array{j: j, depth: depth}
}

// next starts an element; the caller writes it at a.depth+1.
func (a *array) next() {
	if a.n > 0 {
		a.j.raw(",")
	}
	a.n++
	a.j.raw("\n" + strings.Repeat("  ", a.depth+1))
}

func (a *array) elem(v any) {
	a.next()
	a.j.value(v, a.depth+1)
}

func (a *array) close() {
	if a.n > 0 {
		a.j.raw("\n" + strings.Repeat("  ", a.depth))
	}
	a.j.raw("]")
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// writeCycloneDX writes a CycloneDX document; subject names the package or artifact of a filtered SBOM ("" for the
// whole repository). Vulnerabilities come last, in the order they are first found, each with the components it
// affects in path order.
func writeCycloneDX(j *jsonWriter, rp *repo.Repository, each rowSource, subject, now string) error {
	type ref struct {
		Ref string `json:"ref"`
	}
	type vuln struct {
		fields   map[string]any // everything but affects
		affected affectedList
	}
	vulns := map[string]*vuln{}
	var order []*vuln
	spool := &affectSpool{}
	defer spool.close()

	j.raw(`{` + "\n" + `  "bomFormat": "CycloneDX",` + "\n" + `  "components": `)
	comps := j.array(1)
	err := each(func(r *ReportRow) error {
		c := map[string]any{"type": "library", "bom-ref": r.PURL, "purl": r.PURL,
			"hashes": []map[string]string{{"alg": "SHA-256", "content": strings.TrimPrefix(r.Digest, "sha256:")}}}
		if pkg, err := ParsePURL(r.PURL); err == nil {
			c["name"], c["version"] = pkg.Name, pkg.Version
		} else {
			c["name"] = r.Path
		}
		comps.elem(c)
		for i, f := range r.Findings {
			v, ok := vulns[f.ID]
			if !ok {
				m := map[string]any{"id": f.ID, "description": f.Summary,
					"ratings": []map[string]any{{"severity": f.Severity, "score": f.Score}}}
				if len(f.Aliases) > 0 {
					refs := []map[string]string{}
					for _, a := range f.Aliases {
						refs = append(refs, map[string]string{"id": a})
					}
					m["references"] = refs
				}
				if len(f.Fixed) > 0 {
					m["recommendation"] = "Upgrade to " + strings.Join(f.Fixed, " or ")
				}
				markCycloneDX(m, &r.Findings[i])
				v = &vuln{fields: m, affected: affectedList{head: -1, tail: -1}}
				vulns[f.ID] = v
				order = append(order, v)
			}
			if err := spool.add(&v.affected, r.PURL); err != nil {
				return err
			}
		}
		return j.err
	})
	if err != nil {
		return err
	}
	comps.close()
	j.field("metadata", map[string]any{
		"timestamp": now,
		"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "stashyard", "version": buildinfo.Version}}},
		"component": sbomComponent(rp, subject),
	})
	j.field("specVersion", "1.6")
	j.field("version", 1)
	j.raw(",\n  \"vulnerabilities\": ")
	vs := j.array(1)
	for _, v := range order {
		// "affects" sorts first among the fields: write it, then the others without their opening brace.
		vs.next()
		j.raw("{\n      \"affects\": ")
		affects := j.array(3)
		if err := spool.each(&v.affected, func(purl string) error {
			affects.elem(ref{Ref: purl})
			return j.err
		}); err != nil {
			return err
		}
		affects.close()
		j.raw(",")
		rest, err := json.MarshalIndent(v.fields, "    ", "  ")
		if err != nil {
			return err
		}
		j.raw(string(rest[1:]))
	}
	vs.close()
	j.raw("\n}\n")
	return j.err
}

// sbomComponent is the CycloneDX metadata component: the repository, or the package or artifact in it.
func sbomComponent(rp *repo.Repository, subject string) map[string]string {
	if subject == "" {
		return map[string]string{"type": "application", "name": rp.Name, "bom-ref": "repository:" + rp.Name}
	}
	c := map[string]string{"type": "library", "name": subject, "bom-ref": "repository:" + rp.Name + ":" + subject}
	if pkg, err := ParsePURL(subject); err == nil {
		c["name"], c["purl"] = pkg.Name, subject
		if pkg.Version != "" {
			c["version"] = pkg.Version
		}
	} else if pkg, err := ParsePURL(subject + "@0"); err == nil {
		c["name"], c["purl"] = pkg.Name, subject // a package without a version: every version of it
	}
	return c
}

// writeSPDX writes an SPDX document. The document DESCRIBES each package, so the relationships follow from the
// number of packages alone.
func writeSPDX(j *jsonWriter, rp *repo.Repository, each rowSource, subject, now string) error {
	name := "stashyard-repository-" + rp.Name
	if subject != "" {
		name += "-" + subject
	}
	j.raw(`{` + "\n" + `  "SPDXID": "SPDXRef-DOCUMENT"`)
	j.field("creationInfo", map[string]any{"created": now, "creators": []string{"Tool: stashyard-" + buildinfo.Version}})
	j.field("dataLicense", "CC0-1.0")
	j.field("documentNamespace", "https://stashyard.invalid/spdx/"+rp.Name+"/"+url.PathEscape(subject)+"/"+now)
	j.field("name", name)
	j.raw(",\n  \"packages\": ")
	pkgs := j.array(1)
	err := each(func(r *ReportRow) error {
		p := map[string]any{"SPDXID": spdxID(pkgs.n + 1), "name": r.Path, "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
			"checksums":    []map[string]string{{"algorithm": "SHA256", "checksumValue": strings.TrimPrefix(r.Digest, "sha256:")}},
			"externalRefs": []map[string]string{{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": r.PURL}},
		}
		if pkg, err := ParsePURL(r.PURL); err == nil {
			p["name"], p["versionInfo"] = pkg.Name, pkg.Version
		}
		markSPDX(p, r, now)
		pkgs.elem(p)
		return j.err
	})
	if err != nil {
		return err
	}
	pkgs.close()
	j.raw(",\n  \"relationships\": ")
	rels := j.array(1)
	for i := range pkgs.n {
		rels.elem(map[string]string{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": spdxID(i + 1)})
	}
	rels.close()
	j.field("spdxVersion", "SPDX-2.3")
	j.raw("\n}\n")
	return j.err
}

func spdxID(n int) string { return fmt.Sprintf("SPDXRef-Package-%d", n) }

// affectSpool holds the components each vulnerability of a CycloneDX SBOM affects until the vulnerabilities are
// written, after every component. Each vulnerability's components are a linked list of records, so memory holds
// only the ends of each list. Records stay in memory up to affectSpoolMemory bytes, then go to a temporary file.
//
// A record is the offset of the next record of the list plus one (0 at the end), 8 bytes; the length of the
// package URL, 4 bytes; and the package URL.
type affectSpool struct {
	buf     []byte   // records from offset flushed on, not yet in the file
	flushed int64    // bytes in the file
	file    *os.File // nil until the buffer first fills
}

// affectedList is one vulnerability's list in an affectSpool: offsets of its first and last records, -1 if none.
type affectedList struct{ head, tail int64 }

// affectSpoolMemory is how many bytes of records an affectSpool keeps in memory.
var affectSpoolMemory = 4 << 20

const affectHeader = 12

func (s *affectSpool) add(l *affectedList, purl string) error {
	off := s.flushed + int64(len(s.buf))
	var hdr [affectHeader]byte
	binary.LittleEndian.PutUint32(hdr[8:], uint32(len(purl))) //nolint:gosec // G115: a package URL is far shorter
	s.buf = append(append(s.buf, hdr[:]...), purl...)
	if l.tail >= 0 {
		if err := s.patch(l.tail, uint64(off)+1); err != nil { //nolint:gosec // G115: offsets are not negative
			return err
		}
	} else {
		l.head = off
	}
	l.tail = off
	if len(s.buf) < affectSpoolMemory {
		return nil
	}
	if s.file == nil {
		f, err := os.CreateTemp("", "stashyard-sbom-*")
		if err != nil {
			return err
		}
		_ = os.Remove(f.Name()) // gone when closed, even if the process dies
		s.file = f
	}
	if _, err := s.file.WriteAt(s.buf, s.flushed); err != nil {
		return err
	}
	s.flushed += int64(len(s.buf))
	s.buf = s.buf[:0]
	return nil
}

// patch sets the next-record field of the record at off.
func (s *affectSpool) patch(off int64, next uint64) error {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], next)
	if off >= s.flushed {
		copy(s.buf[off-s.flushed:], b[:])
		return nil
	}
	_, err := s.file.WriteAt(b[:], off)
	return err
}

// read reads len(p) bytes at off.
func (s *affectSpool) read(p []byte, off int64) error {
	if off >= s.flushed {
		copy(p, s.buf[off-s.flushed:])
		return nil
	}
	_, err := s.file.ReadAt(p, off)
	return err
}

// each calls fn with the package URLs of l in the order they were added.
func (s *affectSpool) each(l *affectedList, fn func(purl string) error) error {
	var hdr [affectHeader]byte
	var purl []byte
	for off := l.head; off >= 0; {
		if err := s.read(hdr[:], off); err != nil {
			return err
		}
		n := binary.LittleEndian.Uint32(hdr[8:])
		if cap(purl) < int(n) {
			purl = make([]byte, n)
		}
		purl = purl[:n]
		if err := s.read(purl, off+affectHeader); err != nil {
			return err
		}
		if err := fn(string(purl)); err != nil {
			return err
		}
		off = int64(binary.LittleEndian.Uint64(hdr[:8])) - 1 //nolint:gosec // G115: as written by add
	}
	return nil
}

func (s *affectSpool) close() {
	if s.file != nil {
		_ = s.file.Close()
	}
}
