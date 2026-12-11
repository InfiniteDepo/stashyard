// SPDX-License-Identifier: Apache-2.0

package cran

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// ecosystem is CRAN's name in OSV.
const ecosystem = "CRAN"

// maxLocalFiles caps the package files read of a local repository to find the packages it hosts.
const maxLocalFiles = 1 << 20

// field is one field of a DCF record (a DESCRIPTION file, or an index entry). A value spanning several lines keeps
// its continuation lines as they are, leading whitespace included.
type field struct {
	Key   string `json:"k"`
	Value string `json:"v"`
}

// record is a DCF record, its fields in order.
type record []field

func (rec record) get(key string) string {
	for _, f := range rec {
		if f.Key == key {
			return strings.TrimSpace(f.Value)
		}
	}
	return ""
}

// count returns how many times a field appears in the record.
func (rec record) count(key string) int {
	n := 0
	for _, f := range rec {
		if f.Key == key {
			n++
		}
	}
	return n
}

const (
	// maxRecord caps a DCF record's size, and maxFields its fields.
	maxRecord = 8 << 20
	maxFields = 1000
)

// parseDCF reads records in Debian control file format, as R writes DESCRIPTION files and indexes: "Key: value"
// lines, continuation lines starting with whitespace, records separated by blank lines. Its work is linear in the
// input: a field's continuation lines are joined once, when the field ends.
func parseDCF(b []byte) ([]record, error) {
	var out []record
	var cur record
	var lines []string // the current field's value, line by line
	size := 0
	endField := func() {
		if len(lines) > 0 {
			cur[len(cur)-1].Value = strings.Join(lines, "\n")
			lines = lines[:0]
		}
	}
	endRecord := func() {
		endField()
		if cur != nil {
			out, cur = append(out, cur), nil
		}
		size = 0
	}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if size += len(line) + 1; size > maxRecord {
			return nil, fmt.Errorf("line %d: a record larger than %d MiB", i+1, maxRecord>>20)
		}
		switch {
		case strings.TrimSpace(line) == "":
			endRecord()
		case line[0] == ' ' || line[0] == '\t':
			if cur == nil {
				return nil, fmt.Errorf("line %d: a continuation line outside a field", i+1)
			}
			if len(lines) == 0 {
				lines = append(lines, cur[len(cur)-1].Value)
			}
			lines = append(lines, line)
		default:
			endField()
			k, v, ok := strings.Cut(line, ":")
			if !ok || k == "" || strings.ContainsAny(k, " \t") {
				return nil, fmt.Errorf("line %d: not a field", i+1)
			}
			if len(cur) >= maxFields {
				return nil, fmt.Errorf("line %d: a record with more than %d fields", i+1, maxFields)
			}
			cur = append(cur, field{Key: k, Value: strings.TrimLeft(v, " \t")})
		}
	}
	endRecord()
	return out, nil
}

// writeDCF writes records in DCF format.
func writeDCF(buf *bytes.Buffer, recs []record) {
	for i, rec := range recs {
		if i > 0 {
			buf.WriteByte('\n')
		}
		for _, f := range rec {
			buf.WriteString(f.Key)
			buf.WriteString(": ")
			buf.WriteString(f.Value)
			buf.WriteByte('\n')
		}
	}
}

// indexFields are the DESCRIPTION fields an index lists, in R's order (tools::write_PACKAGES), MD5sum computed.
var indexFields = []string{"Package", "Version", "Priority", "Depends", "Imports", "LinkingTo", "Suggests",
	"Enhances", "License", "License_is_FOSS", "License_restricts_use", "OS_type", "Archs", "MD5sum",
	"NeedsCompilation", "Built"}

// indexRecord picks a DESCRIPTION's index fields, with the package file's MD5.
func indexRecord(desc record, md5 string) record {
	var out record
	for _, k := range indexFields {
		if k == "MD5sum" {
			out = append(out, field{Key: k, Value: md5})
			continue
		}
		for _, f := range desc {
			if f.Key == k {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// entry is a package's highest version in an index.
type entry struct {
	rec    record
	file   pkgFile
	remote bool // from a remote repository (at any depth)
}

// newer reports whether version a is higher than b.
func newer(a, b string) bool {
	c, ok := vuln.CompareVersions(ecosystem, a, b)
	return ok && c > 0
}

// index serves a directory's index: each package's highest version the caller may read.
func (h *handler) index(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dir string, gz bool) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	entries, err := h.collect(r, rp, dir, 0, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	slices.Sort(names)
	recs := make([]record, 0, len(names))
	for _, n := range names {
		recs = append(recs, entries[n].rec)
	}
	var buf bytes.Buffer
	writeDCF(&buf, recs)
	body, ct := buf.Bytes(), "text/plain; charset=utf-8"
	if gz {
		var z bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&z, gzip.BestSpeed)
		_, _ = zw.Write(body)
		_ = zw.Close()
		body, ct = z.Bytes(), "application/gzip"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// collect gathers the highest version of each package in a directory of rp. Through a virtual repository, remote
// versions of a package a local member hosts are left out, whatever the caller may read. Versions whose package
// files the caller may not read are left out.
func (h *handler) collect(r *http.Request, rp *repo.Repository, dir string, depth int, chain []*repo.Repository) (map[string]entry, error) {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
	}
	readable := func(p string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, p, auth.Read) != nil {
				return false
			}
		}
		return true
	}
	out := map[string]entry{}
	add := func(e entry) {
		if old, ok := out[e.file.name]; !ok || newer(e.file.version, old.file.version) {
			out[e.file.name] = e
		}
	}
	switch rp.Kind {
	case repo.Local:
		arts, err := h.listAll(ctx, rp.ID, dir+"/")
		if err != nil {
			return nil, err
		}
		for _, a := range arts {
			f, ok := parseFile(dir, strings.TrimPrefix(a.Path, dir+"/"))
			var m meta
			if !ok || a.Path != f.path() || json.Unmarshal(a.Metadata, &m) != nil || len(m.Index) == 0 || !readable(a.Path) {
				continue
			}
			add(entry{rec: m.Index, file: f})
		}
	case repo.Remote:
		recs, err := h.remoteIndex(ctx, rp, dir)
		if isNotFound(err) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		for _, rec := range recs {
			f := pkgFile{dir: dir, name: rec.get("Package"), version: rec.get("Version")}
			if readable(f.path()) {
				add(entry{rec: rec, file: f, remote: true})
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return out, nil
		}
		members := h.allMembers(ctx, rp)
		hosted, err := h.localNames(ctx, members, depth+1)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if h.svc.Auth.Authorize(r, m, "", auth.Read) != nil {
				continue
			}
			got, err := h.collect(r, m, dir, depth+1, chain)
			if err != nil {
				return nil, err
			}
			for _, e := range got {
				if !e.remote || !hosted[e.file.name] {
					add(e)
				}
			}
		}
	}
	return out, nil
}

// localNames returns the packages that local repositories among members (or nested in virtual members) host, in
// any directory, whatever the caller may read: remote versions of them stay hidden (dependency confusion).
func (h *handler) localNames(ctx context.Context, members []*repo.Repository, depth int) (map[string]bool, error) {
	out := map[string]bool{}
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			paths, err := h.svc.Artifacts.Paths(ctx, m.ID, "", maxLocalFiles)
			if err != nil {
				return nil, err
			}
			for _, p := range paths {
				if f, ok := parseFile(path.Dir(p.Path), path.Base(p.Path)); ok {
					out[f.name] = true
				}
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				got, err := h.localNames(ctx, h.allMembers(ctx, m), depth+1)
				if err != nil {
					return nil, err
				}
				for n := range got {
					out[n] = true
				}
			}
		}
	}
	return out, nil
}

// memo keeps a few parsed remote indexes, by their cached copy's digest: CRAN's source index has over 20,000
// entries, too many to read and parse on every request.
type memo struct {
	mu    sync.Mutex
	m     map[string][]record
	order []string
}

const memoSize = 4

func newMemo() *memo { return &memo{m: map[string][]record{}} }

func (c *memo) get(key string) ([]record, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}

func (c *memo) put(key string, v []record) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[key]; ok {
		return
	}
	if len(c.order) >= memoSize {
		delete(c.m, c.order[0])
		c.order = c.order[1:]
	}
	c.m[key], c.order = v, append(c.order, key)
}
