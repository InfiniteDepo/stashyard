// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/unpack"
)

const (
	maxComposerJSON = 1 << 20 // a composer.json
	maxMetadata     = 64 << 20
)

var (
	// nameRE is Composer's package name rule (vendor/name, lowercase).
	nameRE = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	// versionRE is what a stored version (and so an archive's file name) may be.
	versionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	// keyRE is a dist key: a stored version, an upstream reference, or a hash of the upstream URL.
	keyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$`)

	modifier    = `[._-]?(?:(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*)?)?([.-]?dev)?`
	classicalRE = regexp.MustCompile(`(?i)^v?(\d{1,5})(\.\d+)?(\.\d+)?(\.\d+)?` + modifier + `$`)
	dateRE      = regexp.MustCompile(`(?i)^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})` + modifier + `$`)
	branchRE    = regexp.MustCompile(`(?i)^v?(\d+)(\.(?:\d+|[x*]))?(\.(?:\d+|[x*]))?(\.(?:\d+|[x*]))?$`)
	nonDigitRE  = regexp.MustCompile(`\D`)
)

// normalizeVersion normalizes a version as Composer's VersionParser does (1.0 is 1.0.0.0, v2.1-beta1 is
// 2.1.0.0-beta1, 1.x-dev is 1.9999999.9999999.9999999-dev, dev-<branch> stays), and reports whether Composer can
// read it at all: one version it cannot read makes it refuse the whole package.
func normalizeVersion(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 128 {
		return "", false
	}
	if i := strings.Index(v, "+"); i > 0 && !strings.ContainsAny(v[i+1:], " \t") {
		v = v[:i] // build metadata
	}
	if len(v) > 4 && strings.EqualFold(v[:4], "dev-") {
		return "dev-" + v[4:], true
	}
	var m []string
	var out string
	idx := 0
	if m = classicalRE.FindStringSubmatch(v); m != nil {
		out = m[1]
		for _, p := range m[2:5] {
			if p == "" {
				p = ".0"
			}
			out += p
		}
		idx = 5
	} else if m = dateRE.FindStringSubmatch(v); m != nil {
		out = nonDigitRE.ReplaceAllString(m[1], ".")
		idx = 2
	}
	if m != nil {
		if s := strings.ToLower(m[idx]); s != "" {
			if s == "stable" {
				return out, true
			}
			switch s {
			case "a":
				s = "alpha"
			case "b":
				s = "beta"
			case "p", "pl":
				s = "patch"
			case "rc":
				s = "RC"
			}
			out += "-" + s + strings.TrimLeft(m[idx+1], ".-")
		}
		if m[idx+2] != "" {
			out += "-dev"
		}
		return out, true
	}
	// A branch: 1.x-dev, 2.0.x-dev, or <name>-dev.
	if b, ok := cutDev(v); ok {
		if bm := branchRE.FindStringSubmatch(b); bm != nil {
			out = bm[1]
			for _, p := range bm[2:5] {
				switch {
				case p == "":
					p = ".9999999"
				case strings.ContainsAny(p, "xX*"):
					p = ".9999999"
				}
				out += p
			}
			return out + "-dev", true
		}
		return "dev-" + b, b != ""
	}
	return "", false
}

func cutDev(v string) (string, bool) {
	l := strings.ToLower(v)
	if !strings.HasSuffix(l, "dev") {
		return "", false
	}
	b := v[:len(v)-3]
	return strings.TrimRight(b, ".-"), true
}

// isDev reports whether a version is a development version (Composer lists them in <name>~dev.json).
func isDev(v string) bool {
	l := strings.ToLower(v)
	return strings.HasPrefix(l, "dev-") || strings.HasSuffix(l, "-dev") || strings.HasSuffix(l, ".x-dev")
}

// readComposerJSON reads the composer.json at the root of an archive, or in its single top-level directory (as
// GitHub archives lay it out).
func readComposerJSON(r io.ReaderAt, size int64) (map[string]json.RawMessage, error) {
	zr, err := unpack.OpenZip(r, size, unpack.MaxEntries)
	if errors.Is(err, unpack.ErrTooLarge) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("not a zip archive: %w", err)
	}
	var found *zip.File
	for _, f := range zr.File {
		n := strings.TrimPrefix(f.Name, "./")
		if n == "composer.json" {
			found = f
			break
		}
		if d, rest, ok := strings.Cut(n, "/"); ok && d != "" && rest == "composer.json" && found == nil {
			found = f
		}
	}
	if found == nil {
		return nil, errors.New("the archive has no composer.json at its root")
	}
	if found.UncompressedSize64 > maxComposerJSON {
		return nil, errors.New("composer.json is too large")
	}
	rc, err := found.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxComposerJSON+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxComposerJSON {
		return nil, errors.New("composer.json is too large")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("composer.json is not a JSON object: %w", err)
	}
	return doc, nil
}

// str returns a string field of a JSON object, or "".
func str(doc map[string]json.RawMessage, k string) string {
	var s string
	_ = json.Unmarshal(doc[k], &s)
	return s
}

// upstreamDoc is a Composer 2 metadata document (p2/<vendor>/<name>.json).
type upstreamDoc struct {
	Packages map[string][]map[string]json.RawMessage `json:"packages"`
	Minified string                                  `json:"minified"`
}

// versions returns a metadata document's versions of a package, expanded if the document is minified
// (composer/2.0: each version lists only what changed from the one before, "__unset" removing a key).
func versions(b []byte, name string) ([]map[string]json.RawMessage, error) {
	var doc upstreamDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("invalid metadata: %w", err)
	}
	list := doc.Packages[name]
	if doc.Minified != "composer/2.0" {
		return list, nil
	}
	out := make([]map[string]json.RawMessage, 0, len(list))
	var last map[string]json.RawMessage
	for _, v := range list {
		cur := make(map[string]json.RawMessage, len(last)+len(v))
		for k, x := range last {
			cur[k] = x
		}
		for k, x := range v {
			if bytes.Equal(bytes.TrimSpace(x), []byte(`"__unset"`)) {
				delete(cur, k)
				continue
			}
			cur[k] = x
		}
		out = append(out, cur)
		last = cur
	}
	return out, nil
}

// dist is a version's archive as metadata describes it.
type dist struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Reference string `json:"reference,omitempty"`
	Shasum    string `json:"shasum,omitempty"`
}

func distOf(v map[string]json.RawMessage) (dist, bool) {
	var d dist
	if json.Unmarshal(v["dist"], &d) != nil || d.URL == "" || (d.Type != "zip" && d.Type != "") {
		return d, false
	}
	return d, true
}
