// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	maxVersionFile  = 32
	maxChecksumFile = 128
	maxMetadata     = 1 << 20
)

// tarballInfo is what a package tarball says of itself.
type tarballInfo struct {
	Name    string
	Version string
	App     string
	// Inner is the SHA-256 of VERSION, metadata.config and contents.tar.gz, which the registry lists as the
	// release's inner checksum.
	Inner []byte
	Deps  []Dependency
	// Description, Licenses and Links are what mix hex.info shows.
	Description string
	Licenses    []string
	Links       map[string]string
}

// readTarball reads a package tarball (format version 3, as mix hex.build and rebar3 hex build make it): an
// uncompressed tar of VERSION, CHECKSUM, metadata.config and contents.tar.gz, in that order. It checks the inner
// checksum CHECKSUM gives and reads the name, version and requirements from metadata.config. contents.tar.gz is
// hashed, not unpacked.
func readTarball(r io.Reader) (*tarballInfo, error) {
	tr := tar.NewReader(r)
	var version, checksum, metadata []byte
	var contents bool
	h := sha256.New()
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the package is not a readable tar: %w", err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if seen[name] {
			return nil, fmt.Errorf("the package has more than one %s", name)
		}
		seen[name] = true
		if hdr.Typeflag != tar.TypeReg && slices.Contains([]string{"VERSION", "CHECKSUM", "metadata.config", "contents.tar.gz"}, name) {
			return nil, fmt.Errorf("%s in the package is not a regular file", name)
		}
		read := func(limit int64) ([]byte, error) {
			b, err := io.ReadAll(io.LimitReader(tr, limit+1))
			if err == nil && int64(len(b)) > limit {
				err = fmt.Errorf("%s in the package is too large", name)
			}
			return b, err
		}
		switch name {
		case "VERSION":
			version, err = read(maxVersionFile)
		case "CHECKSUM":
			checksum, err = read(maxChecksumFile)
		case "metadata.config":
			metadata, err = read(maxMetadata)
		case "contents.tar.gz":
			if version == nil || metadata == nil {
				return nil, errors.New("the package's contents.tar.gz comes before its VERSION or metadata.config (build it with mix hex.build or rebar3 hex build)")
			}
			h.Write(version)
			h.Write(metadata)
			_, err = io.Copy(h, tr) //nolint:gosec // G110: an uncompressed entry of a tarball whose size the upload limits
			contents = true
		}
		if err != nil {
			return nil, err
		}
	}
	switch {
	case version == nil || metadata == nil || !contents || checksum == nil:
		return nil, errors.New("the package needs VERSION, CHECKSUM, metadata.config and contents.tar.gz (build it with mix hex.build or rebar3 hex build)")
	case string(bytes.TrimSpace(version)) != "3":
		return nil, fmt.Errorf("the package is in tarball format %q; only format 3 is accepted", bytes.TrimSpace(version))
	}
	inner := h.Sum(nil)
	if want, err := hex.DecodeString(strings.TrimSpace(string(checksum))); err != nil || !bytes.Equal(want, inner) {
		return nil, errors.New("the package's CHECKSUM does not match its contents")
	}
	info, err := parseMetadata(string(metadata))
	if err != nil {
		return nil, err
	}
	info.Inner = inner
	return info, nil
}

// parseMetadata reads the name, version, app and requirements from metadata.config.
func parseMetadata(s string) (*tarballInfo, error) {
	terms, err := readTerms(s)
	if err != nil {
		return nil, err
	}
	m := map[string]term{}
	for _, t := range terms {
		tp, ok := t.(tuple)
		if !ok || len(tp) != 2 {
			return nil, errors.New("metadata.config holds a term that is not a {Key, Value} pair")
		}
		k, ok := tp[0].(string)
		if !ok {
			return nil, errors.New("metadata.config holds a key that is not a binary")
		}
		m[k] = tp[1]
	}
	info := &tarballInfo{Name: termString(m["name"]), Version: termString(m["version"]), App: termString(m["app"])}
	switch {
	case !nameRE.MatchString(info.Name):
		return nil, fmt.Errorf("metadata.config gives no valid package name (lowercase letters, digits and underscores, starting with a letter): %q", info.Name)
	case !versionRE.MatchString(info.Version):
		return nil, fmt.Errorf("metadata.config gives no valid version (a semantic version, such as 1.2.3): %q", info.Version)
	}
	info.Description = termString(m["description"])
	if l, ok := m["licenses"].([]term); ok {
		for _, x := range l {
			if s := termString(x); s != "" {
				info.Licenses = append(info.Licenses, s)
			}
		}
	}
	if links, ok := proplist(m["links"]); ok {
		info.Links = map[string]string{}
		for k, v := range links {
			info.Links[k] = termString(v)
		}
	}
	if req, ok := m["requirements"]; ok {
		if info.Deps, err = requirements(req); err != nil {
			return nil, err
		}
	}
	return info, nil
}

// requirements reads metadata.config's requirements in any of the forms hex_core accepts: a map or list of
// {Name, Requirement} pairs, or the legacy list of property lists that each give their "name".
func requirements(t term) ([]Dependency, error) {
	type pair struct {
		name string
		spec term
	}
	var pairs []pair
	switch v := t.(type) {
	case termMap:
		for _, kv := range v {
			pairs = append(pairs, pair{termString(kv[0]), kv[1]})
		}
	case []term:
		for _, it := range v {
			if tp, ok := it.(tuple); ok && len(tp) == 2 {
				if _, isKey := tp[0].(string); isKey {
					if _, isSpec := proplist(tp[1]); isSpec {
						pairs = append(pairs, pair{termString(tp[0]), tp[1]})
						continue
					}
				}
			}
			p, ok := proplist(it)
			if !ok || termString(p["name"]) == "" {
				return nil, errors.New("metadata.config: a requirement is neither {Name, Spec} nor names its package")
			}
			pairs = append(pairs, pair{termString(p["name"]), it})
		}
	default:
		return nil, errors.New("metadata.config: requirements is neither a map nor a list")
	}
	var out []Dependency
	for _, p := range pairs {
		spec, ok := proplist(p.spec)
		if !ok || !nameRE.MatchString(p.name) {
			return nil, fmt.Errorf("metadata.config: invalid requirement %q", p.name)
		}
		d := Dependency{Package: p.name, Requirement: termString(spec["requirement"]), Optional: termBool(spec["optional"]),
			App: termString(spec["app"]), Repository: termString(spec["repository"])}
		if d.App == d.Package {
			d.App = "" // the registry leaves out an app named as its package
		}
		if d.Requirement == "" {
			return nil, fmt.Errorf("metadata.config: requirement %s has no version requirement", p.name)
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Dependency) int { return strings.Compare(a.Package, b.Package) })
	return out, nil
}
