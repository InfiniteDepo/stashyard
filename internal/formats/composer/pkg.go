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
	keyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
)

// isDev reports whether a version is a development version (Composer lists them in <name>~dev.json).
func isDev(v string) bool {
	l := strings.ToLower(v)
	return strings.HasPrefix(l, "dev-") || strings.HasSuffix(l, "-dev") || strings.HasSuffix(l, ".x-dev")
}

// readComposerJSON reads the composer.json at the root of an archive, or in its single top-level directory (as
// GitHub archives lay it out).
func readComposerJSON(r io.ReaderAt, size int64) (map[string]json.RawMessage, error) {
	zr, err := zip.NewReader(r, size)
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
