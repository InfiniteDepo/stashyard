// SPDX-License-Identifier: Apache-2.0

package chef

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	// maxMetadataFile caps metadata.json or metadata.rb read from a tarball.
	maxMetadataFile = 1 << 20
	// maxField caps a metadata string kept (a description, a constraint), and maxDeps the dependencies and
	// platforms kept.
	maxField = 1 << 10
	maxDeps  = 1000
)

var (
	// maxUnpacked caps how much of a tarball is decompressed while it is read, and maxEntries its entries.
	// Variables for tests.
	maxUnpacked int64 = 1 << 30
	maxEntries        = 100000
)

// meta is what a cookbook version's metadata says of it, as stored with its tarball.
type meta struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Maintainer   string            `json:"maintainer,omitempty"`
	Description  string            `json:"description,omitempty"`
	License      string            `json:"license,omitempty"`
	SourceURL    string            `json:"source_url,omitempty"`
	IssuesURL    string            `json:"issues_url,omitempty"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Platforms    map[string]string `json:"platforms,omitempty"`
	// Category is the Supermarket category a share gives.
	Category string `json:"category,omitempty"`
}

// capReader fails once more than n bytes are read through it, and on every read after: io.ReadFull and io.CopyN
// drop an error that comes with the last bytes they need.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n < 0 {
		return 0, fmt.Errorf("the tarball is larger than %d KiB unpacked", maxUnpacked>>10)
	}
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, fmt.Errorf("the tarball is larger than %d KiB unpacked", maxUnpacked>>10)
	}
	return n, err
}

// metadataFiles are a top directory's metadata files.
type metadataFiles struct{ json, rb []byte }

// readCookbook reads a cookbook tarball (a .tgz with one top directory, as knife supermarket share and the
// Supermarket make it: <name>/metadata.json, or <name>/metadata.rb for old cookbooks) and returns what its
// metadata says. The whole tarball is read, within maxUnpacked and maxEntries: one with a link or a special file
// anywhere, with an absolute path, a backslash or a ".." part in any entry's name (a client unpacking it would write
// outside the cookbook), or with metadata in two top directories (which tools would read differently), is refused.
// metadata.rb is read as data, never run (see parseMetadataRB).
func readCookbook(r io.Reader) (*meta, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("the cookbook is not a .tgz")
	}
	tr := tar.NewReader(&capReader{r: zr, n: maxUnpacked})
	tops := map[string]*metadataFiles{}
	for entries := 0; ; entries++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the cookbook is not a readable .tgz: %w", err)
		}
		if entries >= maxEntries {
			return nil, fmt.Errorf("the cookbook has more than %d entries", maxEntries)
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeDir, tar.TypeXGlobalHeader:
		case tar.TypeSymlink, tar.TypeLink:
			return nil, fmt.Errorf("the cookbook holds a link (%q); share it without links", hdr.Name)
		default:
			return nil, fmt.Errorf("the cookbook holds %q, which is neither a file nor a directory", hdr.Name)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if path.IsAbs(name) || strings.Contains(name, `\`) || slices.Contains(strings.Split(name, "/"), "..") {
			// A client unpacking it would write outside the cookbook's directory.
			return nil, fmt.Errorf("the cookbook holds %q, a path outside its directory", hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		top, file := path.Split(path.Clean(name))
		top = strings.TrimSuffix(top, "/")
		if (file != "metadata.json" && file != "metadata.rb") || top == "" || strings.Contains(top, "/") {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxMetadataFile+1))
		if err != nil {
			return nil, fmt.Errorf("the cookbook is not a readable .tgz: %w", err)
		}
		if len(b) > maxMetadataFile {
			return nil, fmt.Errorf("%s is too large", name)
		}
		f := tops[top]
		if f == nil {
			f = &metadataFiles{}
			tops[top] = f
		}
		dst := &f.json
		if file == "metadata.rb" {
			dst = &f.rb
		}
		if *dst != nil {
			return nil, fmt.Errorf("the cookbook has more than one %s/%s", top, file)
		}
		*dst = b
	}
	switch len(tops) {
	case 0:
		return nil, errors.New("the cookbook has no <cookbook>/metadata.json or metadata.rb in a top directory")
	case 1:
	default:
		return nil, fmt.Errorf("the cookbook has metadata in more than one top directory (%s)",
			strings.Join(slices.Sorted(maps.Keys(tops)), ", "))
	}
	for top, f := range tops {
		var m *meta
		if f.json != nil {
			m, err = parseMetadataJSON(f.json)
		} else {
			m, err = parseMetadataRB(f.rb)
		}
		if err != nil {
			return nil, err
		}
		if m.Name == "" {
			m.Name = top // as Chef names a cookbook whose metadata gives no name
		}
		return m.check()
	}
	panic("unreachable")
}

// check validates a cookbook's name and version, lowercasing the name and writing the version as Chef reads it.
func (m *meta) check() (*meta, error) {
	name, ok := parseName(m.Name)
	if !ok {
		return nil, fmt.Errorf("the metadata gives no valid cookbook name (letters, digits, _ and -, starting with a letter or digit): %q", m.Name)
	}
	version, ok := canonicalVersion(m.Version)
	if !ok || strings.Contains(m.Version, "_") {
		return nil, fmt.Errorf("the metadata gives no valid version (1.2 or 1.2.3): %q", m.Version)
	}
	m.Name, m.Version = name, version
	return m, nil
}

// trim bounds a metadata string.
func trim(s string) string {
	if len(s) > maxField {
		return s[:maxField]
	}
	return s
}

// stringMap reads a metadata map of names to strings (dependencies, platforms), names lowercased. Values that are
// not strings are left out, as are entries past maxDeps.
func stringMap(raw map[string]any) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if s, ok := raw[k].(string); ok && len(out) < maxDeps && len(k) <= maxField {
			out[strings.ToLower(k)] = trim(s)
		}
	}
	return out
}

// parseMetadataJSON reads metadata.json, as knife and Berkshelf write it from metadata.rb.
func parseMetadataJSON(b []byte) (*meta, error) {
	var d struct {
		Name         string         `json:"name"`
		Version      string         `json:"version"`
		Maintainer   string         `json:"maintainer"`
		Description  string         `json:"description"`
		License      string         `json:"license"`
		SourceURL    string         `json:"source_url"`
		IssuesURL    string         `json:"issues_url"`
		Dependencies map[string]any `json:"dependencies"`
		Platforms    map[string]any `json:"platforms"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("metadata.json: %w", err)
	}
	return &meta{Name: d.Name, Version: d.Version, Maintainer: trim(d.Maintainer), Description: trim(d.Description),
		License: trim(d.License), SourceURL: trim(d.SourceURL), IssuesURL: trim(d.IssuesURL),
		Dependencies: stringMap(d.Dependencies), Platforms: stringMap(d.Platforms)}, nil
}

// rbLine is a metadata.rb call this server reads: a known method with one or two literal strings, in single quotes
// or in double quotes without escapes or interpolation, with or without parentheses, and an optional comment.
var rbLine = regexp.MustCompile(`^\s*(name|version|maintainer|description|license|source_url|issues_url|depends|supports)` +
	`(?:\s+|\s*\(\s*)('[^'\\]*'|"[^"\\#]*")(?:\s*,\s*('[^'\\]*'|"[^"\\#]*"))?\s*\)?\s*(?:#.*)?$`)

// parseMetadataRB reads metadata.rb as data: metadata.rb is Ruby, which this server never runs. Only the calls
// rbLine matches count; anything else (a version read from a file, say) is ignored, and a cookbook whose name or
// version is not given that way needs a metadata.json.
func parseMetadataRB(b []byte) (*meta, error) {
	m := &meta{}
	deps, platforms := map[string]any{}, map[string]any{}
	for line := range strings.Lines(string(b)) {
		g := rbLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
		if g == nil {
			continue
		}
		arg, second := g[2][1:len(g[2])-1], ""
		if g[3] != "" {
			second = g[3][1 : len(g[3])-1]
		}
		switch g[1] {
		case "name":
			m.Name = arg
		case "version":
			m.Version = arg
		case "maintainer":
			m.Maintainer = trim(arg)
		case "description":
			m.Description = trim(arg)
		case "license":
			m.License = trim(arg)
		case "source_url":
			m.SourceURL = trim(arg)
		case "issues_url":
			m.IssuesURL = trim(arg)
		case "depends", "supports":
			if second == "" {
				second = ">= 0.0.0"
			}
			if g[1] == "depends" {
				deps[arg] = second
			} else {
				platforms[arg] = second
			}
		}
	}
	if m.Version == "" {
		return nil, errors.New("metadata.rb gives no version as a literal string, and the cookbook has no metadata.json (knife supermarket share and berks package write one)")
	}
	m.Dependencies, m.Platforms = stringMap(deps), stringMap(platforms)
	return m, nil
}
