// SPDX-License-Identifier: Apache-2.0

package nuget

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/infinitedepo/stashyard/internal/unpack"
)

// maxNuspec caps a package's manifest.
const maxNuspec = 1 << 20

// manifest is what the index needs of a package's .nuspec. Stored packages keep it as artifact metadata.
type manifest struct {
	ID               string            `json:"id"`
	Version          string            `json:"version"`
	Title            string            `json:"title,omitempty"`
	Description      string            `json:"description,omitempty"`
	Summary          string            `json:"summary,omitempty"`
	Authors          string            `json:"authors,omitempty"`
	Tags             string            `json:"tags,omitempty"`
	ProjectURL       string            `json:"projectUrl,omitempty"`
	License          string            `json:"license,omitempty"`
	DependencyGroups []dependencyGroup `json:"dependencyGroups,omitempty"`
}

type dependencyGroup struct {
	TargetFramework string       `json:"targetFramework,omitempty"`
	Dependencies    []dependency `json:"dependencies,omitempty"`
}

type dependency struct {
	ID    string `json:"id"`
	Range string `json:"range,omitempty"`
}

// The XML form. Element names match in any namespace, as the schema's namespace varies by version.
type (
	xmlDependency struct {
		ID      string `xml:"id,attr"`
		Version string `xml:"version,attr"`
	}
	xmlGroup struct {
		TargetFramework string          `xml:"targetFramework,attr"`
		Dependencies    []xmlDependency `xml:"dependency"`
	}
	xmlNuspec struct {
		Metadata struct {
			ID          string `xml:"id"`
			Version     string `xml:"version"`
			Title       string `xml:"title"`
			Description string `xml:"description"`
			Summary     string `xml:"summary"`
			Authors     string `xml:"authors"`
			Tags        string `xml:"tags"`
			ProjectURL  string `xml:"projectUrl"`
			License     struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"license"`
			Dependencies struct {
				Groups []xmlGroup      `xml:"group"`
				Flat   []xmlDependency `xml:"dependency"`
			} `xml:"dependencies"`
		} `xml:"metadata"`
	}
)

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// parseNuspec reads a manifest; the version comes back normalized.
func parseNuspec(b []byte) (*manifest, error) {
	var x xmlNuspec
	if err := xml.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	md := x.Metadata
	id := strings.TrimSpace(md.ID)
	version, ok := normalizeVersion(md.Version)
	if !validID(id) || !ok {
		return nil, errors.New("the manifest needs a valid id and version")
	}
	m := &manifest{ID: id, Version: version, Title: truncate(md.Title, 256), Description: truncate(md.Description, 4000),
		Summary: truncate(md.Summary, 1000), Authors: truncate(md.Authors, 1000), Tags: truncate(md.Tags, 1000),
		ProjectURL: truncate(md.ProjectURL, 1000)}
	if md.License.Type == "expression" {
		m.License = truncate(md.License.Value, 256)
	}
	groups := md.Dependencies.Groups
	if len(md.Dependencies.Flat) > 0 {
		groups = append(groups, xmlGroup{Dependencies: md.Dependencies.Flat})
	}
	for _, g := range groups {
		dg := dependencyGroup{TargetFramework: truncate(g.TargetFramework, 64)}
		for _, d := range g.Dependencies {
			if !validID(d.ID) || len(d.Version) > 128 {
				return nil, fmt.Errorf("invalid dependency %q", d.ID)
			}
			dg.Dependencies = append(dg.Dependencies, dependency{ID: d.ID, Range: strings.TrimSpace(d.Version)})
		}
		m.DependencyGroups = append(m.DependencyGroups, dg)
	}
	return m, nil
}

// readNupkg reads a package's manifest: the .nuspec at the root of the zip.
func readNupkg(r io.ReaderAt, size int64) (*manifest, []byte, error) {
	zr, err := unpack.OpenZip(r, size, unpack.MaxEntries)
	if errors.Is(err, unpack.ErrTooLarge) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, fmt.Errorf("not a package: %w", err)
	}
	for _, f := range zr.File {
		if strings.Contains(f.Name, "/") || !strings.HasSuffix(strings.ToLower(f.Name), ".nuspec") {
			continue
		}
		if f.UncompressedSize64 > maxNuspec {
			return nil, nil, errors.New("the .nuspec is too large")
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxNuspec+1))
		_ = rc.Close()
		if err != nil {
			return nil, nil, err
		}
		if len(b) > maxNuspec {
			return nil, nil, errors.New("the .nuspec is too large")
		}
		m, err := parseNuspec(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		return m, b, nil
	}
	return nil, nil, errors.New("not a package: no .nuspec at its root")
}
