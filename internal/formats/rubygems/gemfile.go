// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// maxMetadata caps a gem's metadata.gz, compressed and expanded.
const (
	maxMetadataGz = 1 << 20
	maxMetadata   = 8 << 20
)

// gemSpec is what the index needs of a gem's specification. Stored gems keep it as artifact metadata.
type gemSpec struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Platform             string            `json:"platform,omitempty"`
	Summary              string            `json:"summary,omitempty"`
	Description          string            `json:"description,omitempty"`
	Homepage             string            `json:"homepage,omitempty"`
	Authors              []string          `json:"authors,omitempty"`
	Email                []string          `json:"email,omitempty"`
	Licenses             []string          `json:"licenses,omitempty"`
	Metadata             map[string]string `json:"metadata,omitempty"`
	Dependencies         []gemDep          `json:"dependencies,omitempty"`
	RequiredRuby         [][2]string       `json:"requiredRuby,omitempty"`
	RequiredRubygems     [][2]string       `json:"requiredRubygems,omitempty"`
	Date                 string            `json:"date,omitempty"`
	SpecificationVersion int               `json:"specificationVersion,omitempty"`
	RubygemsVersion      string            `json:"rubygemsVersion,omitempty"`
}

// gemDep is a dependency: runtime or development, with its constraints ([operator, version]).
type gemDep struct {
	Name         string      `json:"name"`
	Type         string      `json:"type"`
	Requirements [][2]string `json:"requirements,omitempty"`
}

// fullName is the gem's file name without ".gem": name-version, and -platform unless it is ruby.
func (s *gemSpec) fullName() string {
	if s.Platform == "" || s.Platform == "ruby" {
		return s.Name + "-" + s.Version
	}
	return s.Name + "-" + s.Version + "-" + s.Platform
}

// The YAML form of a specification, as gem build writes it in metadata.gz (tags such as
// !ruby/object:Gem::Specification are ignored).
type (
	yamlVersion struct {
		Version string `yaml:"version"`
	}
	yamlRequirement struct {
		Requirements []yamlConstraint `yaml:"requirements"`
	}
	yamlConstraint [2]string
	yamlDependency struct {
		Name        string          `yaml:"name"`
		Requirement yamlRequirement `yaml:"requirement"`
		// VersionRequirements is the old name of Requirement.
		VersionRequirements yamlRequirement `yaml:"version_requirements"`
		Type                string          `yaml:"type"`
	}
	yamlStrings []string
	yamlSpec    struct {
		Name                    string            `yaml:"name"`
		Version                 yamlVersion       `yaml:"version"`
		Platform                string            `yaml:"platform"`
		Summary                 string            `yaml:"summary"`
		Description             string            `yaml:"description"`
		Homepage                string            `yaml:"homepage"`
		Authors                 yamlStrings       `yaml:"authors"`
		Email                   yamlStrings       `yaml:"email"`
		Licenses                yamlStrings       `yaml:"licenses"`
		Metadata                map[string]string `yaml:"metadata"`
		Dependencies            []yamlDependency  `yaml:"dependencies"`
		RequiredRubyVersion     yamlRequirement   `yaml:"required_ruby_version"`
		RequiredRubygemsVersion yamlRequirement   `yaml:"required_rubygems_version"`
		Date                    string            `yaml:"date"`
		SpecificationVersion    int               `yaml:"specification_version"`
		RubygemsVersion         string            `yaml:"rubygems_version"`
	}
)

func (c *yamlConstraint) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.SequenceNode || len(n.Content) != 2 {
		return errors.New("a requirement is an operator and a version")
	}
	var v yamlVersion
	if err := n.Content[1].Decode(&v); err != nil {
		return err
	}
	c[0], c[1] = n.Content[0].Value, canonicalVersion(v.Version)
	return nil
}

// UnmarshalYAML accepts a single string or a list (email may be either).
func (s *yamlStrings) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag != "!!null" && n.Value != "" {
			*s = []string{n.Value}
		}
		return nil
	case yaml.SequenceNode:
		var list []*string
		if err := n.Decode(&list); err != nil {
			return err
		}
		for _, e := range list {
			if e != nil && *e != "" {
				*s = append(*s, *e)
			}
		}
		return nil
	}
	return errors.New("expected a string or a list")
}

func constraints(r yamlRequirement) [][2]string {
	var out [][2]string
	for _, c := range r.Requirements {
		if c[0] == ">=" && c[1] == "0" {
			continue // no constraint
		}
		out = append(out, [2]string(c))
	}
	return out
}

// parseSpec reads a specification in the YAML form.
func parseSpec(b []byte) (*gemSpec, error) {
	var y yamlSpec
	if err := yaml.Unmarshal(b, &y); err != nil {
		return nil, err
	}
	s := &gemSpec{Name: y.Name, Version: canonicalVersion(y.Version.Version), Platform: y.Platform, Summary: y.Summary,
		Description: y.Description, Homepage: y.Homepage, Authors: y.Authors, Email: y.Email, Licenses: y.Licenses,
		Metadata: y.Metadata, RequiredRuby: constraints(y.RequiredRubyVersion),
		RequiredRubygems: constraints(y.RequiredRubygemsVersion), SpecificationVersion: y.SpecificationVersion,
		RubygemsVersion: y.RubygemsVersion}
	if s.Platform == "" {
		s.Platform = "ruby"
	}
	if s.SpecificationVersion < 0 || s.SpecificationVersion > 100 {
		s.SpecificationVersion = 4 // the current format; Marshal's integers hold at most 32 bits anyway
	}
	if len(y.Date) >= 10 {
		s.Date = y.Date[:10]
	}
	for _, d := range y.Dependencies {
		req := d.Requirement
		if len(req.Requirements) == 0 {
			req = d.VersionRequirements
		}
		typ := strings.TrimPrefix(d.Type, ":")
		if typ != "development" {
			typ = "runtime"
		}
		s.Dependencies = append(s.Dependencies, gemDep{Name: d.Name, Type: typ, Requirements: constraints(req)})
	}
	if !validName(s.Name) || !validVersion(s.Version) || !validPlatform(s.Platform) {
		return nil, errors.New("the specification needs a valid name, version and platform")
	}
	for _, d := range s.Dependencies {
		if !validName(d.Name) {
			return nil, fmt.Errorf("invalid dependency name %q", d.Name)
		}
	}
	for _, list := range append([][][2]string{s.RequiredRuby, s.RequiredRubygems}, depRequirements(s)...) {
		for _, c := range list {
			if !slices.Contains(operators, c[0]) || !validVersion(c[1]) {
				return nil, fmt.Errorf("invalid requirement %q %q", c[0], c[1])
			}
		}
	}
	return s, nil
}

func depRequirements(s *gemSpec) [][][2]string {
	var out [][][2]string
	for _, d := range s.Dependencies {
		out = append(out, d.Requirements)
	}
	return out
}

var operators = []string{"=", "!=", ">", "<", ">=", "<=", "~>"}

// readGem reads the specification from a .gem file: a tar archive holding metadata.gz (the YAML specification),
// data.tar.gz and checksums.yaml.gz.
func readGem(r io.Reader) (*gemSpec, error) {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("not a gem: no metadata.gz")
		}
		if err != nil {
			return nil, fmt.Errorf("not a gem: %w", err)
		}
		if h.Name != "metadata.gz" {
			continue
		}
		if h.Size > maxMetadataGz {
			return nil, errors.New("metadata.gz is too large")
		}
		zr, err := gzip.NewReader(io.LimitReader(tr, maxMetadataGz))
		if err != nil {
			return nil, fmt.Errorf("metadata.gz: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(zr, maxMetadata+1))
		if err != nil {
			return nil, fmt.Errorf("metadata.gz: %w", err)
		}
		if len(b) > maxMetadata {
			return nil, errors.New("the specification is too large")
		}
		s, err := parseSpec(b)
		if err != nil {
			return nil, fmt.Errorf("metadata.gz: %w", err)
		}
		return s, nil
	}
}
