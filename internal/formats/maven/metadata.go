// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// maxMetadata caps a maven-metadata.xml, uploaded or fetched.
const maxMetadata = 4 << 20

// listPage is how many artifacts one listing query returns while metadata is generated.
const listPage = 1000

// timeFormat is how Maven metadata writes times (UTC).
const timeFormat = "20060102150405"

type metadataDoc struct {
	XMLName      xml.Name    `xml:"metadata"`
	ModelVersion string      `xml:"modelVersion,attr,omitempty"`
	GroupID      string      `xml:"groupId,omitempty"`
	ArtifactID   string      `xml:"artifactId,omitempty"`
	Version      string      `xml:"version,omitempty"`
	Versioning   *versioning `xml:"versioning,omitempty"`
	Plugins      []plugin    `xml:"plugins>plugin,omitempty"`
}

type versioning struct {
	Latest           string            `xml:"latest,omitempty"`
	Release          string            `xml:"release,omitempty"`
	Snapshot         *snapshotInfo     `xml:"snapshot,omitempty"`
	Versions         []string          `xml:"versions>version,omitempty"`
	LastUpdated      string            `xml:"lastUpdated,omitempty"`
	SnapshotVersions []snapshotVersion `xml:"snapshotVersions>snapshotVersion,omitempty"`
}

type snapshotInfo struct {
	Timestamp   string `xml:"timestamp,omitempty"`
	BuildNumber int    `xml:"buildNumber,omitempty"`
	LocalCopy   bool   `xml:"localCopy,omitempty"`
}

type snapshotVersion struct {
	Classifier string `xml:"classifier,omitempty"`
	Extension  string `xml:"extension"`
	Value      string `xml:"value"`
	Updated    string `xml:"updated"`
}

type plugin struct {
	Name       string `xml:"name,omitempty"`
	Prefix     string `xml:"prefix"`
	ArtifactID string `xml:"artifactId"`
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func encodeMetadata(doc *metadataDoc) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func parseMetadata(b []byte) (*metadataDoc, error) {
	var doc metadataDoc
	// #nosec G709 -- decoded into plain data structures; encoding/xml expands no external entities.
	if err := xml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// sortVersions orders versions as Maven does, oldest first.
func sortVersions(vs []string) {
	slices.SortStableFunc(vs, func(a, b string) int {
		if c, ok := vuln.CompareVersions("Maven", a, b); ok {
			return c
		}
		return strings.Compare(a, b)
	})
}

// artifactDir splits an artifact folder (group path and artifactId) into coordinates.
func artifactDir(dir string) (group, artifactID string, ok bool) {
	i := strings.LastIndexByte(dir, '/')
	if i <= 0 {
		return "", "", false
	}
	return strings.ReplaceAll(dir[:i], "/", "."), dir[i+1:], true
}

// walk calls fn for every artifact exactly depth folders below prefix, page by page, until fn returns false.
func (h *handler) walk(ctx context.Context, rp *repo.Repository, prefix string, depth int, fn func(*artifact.Artifact) bool) error {
	after := ""
	for {
		page, err := h.svc.Artifacts.ListAt(ctx, rp.ID, prefix, depth, after, listPage)
		if err != nil {
			return err
		}
		for _, a := range page {
			if !fn(a) {
				return nil
			}
		}
		if len(page) < listPage {
			return nil
		}
		after = page[len(page)-1].Path
	}
}

// groupMetadata reports whether a metadata document is a group's (plugin prefixes), the only kind not generated.
func groupMetadata(doc *metadataDoc) bool { return doc.Versioning == nil && len(doc.Plugins) > 0 }

type versionInfo struct {
	version string
	updated time.Time
}

// localVersions returns the versions of the artifact in dir that a local repository holds, up to limit (0: all).
// Only <dir>/<version>/<file> paths are read, never deeper folders. visible, if set, filters versions by the path
// of their first file.
func (h *handler) localVersions(ctx context.Context, rp *repo.Repository, dir string, limit int, visible func(string) bool) ([]versionInfo, error) {
	group, artifactID, ok := artifactDir(dir)
	if !ok {
		return nil, nil
	}
	seen := map[string]int{}
	var out []versionInfo
	err := h.walk(ctx, rp, dir+"/", 2, func(a *artifact.Artifact) bool {
		c, ok := parseFile(a.Path)
		if !ok || c.Group != group || c.Artifact != artifactID {
			return true
		}
		if _, known := seen[c.Version]; !known && visible != nil && !visible(a.Path) {
			seen[c.Version] = -1
			return true
		}
		if seen[c.Version] < 0 {
			return true
		}
		if i, ok := seen[c.Version]; ok {
			if a.UpdatedAt.After(out[i].updated) {
				out[i].updated = a.UpdatedAt
			}
			return true
		}
		seen[c.Version] = len(out)
		out = append(out, versionInfo{c.Version, a.UpdatedAt})
		return limit <= 0 || len(out) < limit
	})
	return out, err
}

// localArtifactMetadata generates an artifact's maven-metadata.xml from the versions stored; nil if there are none.
func (h *handler) localArtifactMetadata(ctx context.Context, rp *repo.Repository, dir string, visible func(string) bool) (*metadataDoc, error) {
	vs, err := h.localVersions(ctx, rp, dir, 0, visible)
	if err != nil || len(vs) == 0 {
		return nil, err
	}
	group, artifactID, _ := artifactDir(dir)
	names := make([]string, len(vs))
	var last time.Time
	for i, v := range vs {
		names[i] = v.version
		if v.updated.After(last) {
			last = v.updated
		}
	}
	return artifactMetadata(group, artifactID, names, last), nil
}

func artifactMetadata(group, artifactID string, versions []string, updated time.Time) *metadataDoc {
	sortVersions(versions)
	v := &versioning{Versions: versions, Latest: versions[len(versions)-1], LastUpdated: updated.UTC().Format(timeFormat)}
	for i := len(versions) - 1; i >= 0; i-- {
		if !isSnapshot(versions[i]) {
			v.Release = versions[i]
			break
		}
	}
	return &metadataDoc{GroupID: group, ArtifactID: artifactID, Versioning: v}
}

// localSnapshotMetadata generates a snapshot version's maven-metadata.xml from its builds; nil if it has no files.
func (h *handler) localSnapshotMetadata(ctx context.Context, rp *repo.Repository, dir string) (*metadataDoc, error) {
	version := path.Base(dir)
	group, artifactID, ok := artifactDir(path.Dir(dir))
	if !ok {
		return nil, nil
	}
	type key struct{ classifier, extension string }
	type best struct {
		value   string
		build   int
		updated time.Time
	}
	latest := map[key]best{}
	var snap snapshotInfo
	var last time.Time
	found := false
	err := h.walk(ctx, rp, dir+"/", 1, func(a *artifact.Artifact) bool {
		c, ok := parseFile(a.Path)
		if !ok || c.Group != group || c.Artifact != artifactID || c.Version != version {
			return true
		}
		if _, _, isSum := splitChecksum(a.Path); isSum {
			return true
		}
		found = true
		if a.UpdatedAt.After(last) {
			last = a.UpdatedAt
		}
		ts, n, unique := c.build()
		if unique && (n > snap.BuildNumber || (n == snap.BuildNumber && ts > snap.Timestamp)) {
			snap = snapshotInfo{Timestamp: ts, BuildNumber: n}
		}
		k := key{c.Classifier, c.Extension}
		if b, ok := latest[k]; !ok || n > b.build || (n == b.build && a.UpdatedAt.After(b.updated)) {
			latest[k] = best{c.FileVersion, n, a.UpdatedAt}
		}
		return true
	})
	if err != nil || !found {
		return nil, err
	}
	v := &versioning{LastUpdated: last.UTC().Format(timeFormat)}
	if snap.BuildNumber > 0 {
		v.Snapshot = &snap
	}
	keys := make([]key, 0, len(latest))
	for k := range latest {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int {
		if c := strings.Compare(a.extension, b.extension); c != 0 {
			return c
		}
		return strings.Compare(a.classifier, b.classifier)
	})
	for _, k := range keys {
		b := latest[k]
		v.SnapshotVersions = append(v.SnapshotVersions, snapshotVersion{Classifier: k.classifier, Extension: k.extension,
			Value: b.value, Updated: b.updated.UTC().Format(timeFormat)})
	}
	return &metadataDoc{ModelVersion: "1.1.0", GroupID: group, ArtifactID: artifactID, Version: version, Versioning: v}, nil
}

// metadata returns maven-metadata.xml of the folder dir: generated for local repositories, cached from the
// upstream for remote ones, and merged across members for virtual ones.
func (h *handler) metadata(r *http.Request, rp *repo.Repository, dir string, depth int, localOnly bool) ([]byte, error) {
	ctx := r.Context()
	p := dir + "/" + metadataFile
	switch rp.Kind {
	case repo.Local:
		var doc *metadataDoc
		var err error
		if isSnapshot(path.Base(dir)) {
			doc, err = h.localSnapshotMetadata(ctx, rp, dir)
		} else {
			doc, err = h.localArtifactMetadata(ctx, rp, dir, h.visibleVersions(r, rp))
		}
		if err != nil {
			return nil, err
		}
		if doc != nil {
			return encodeMetadata(doc)
		}
		// Nothing to generate from: a group's plugin prefixes are served as uploaded.
		a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
		if err != nil {
			return nil, err
		}
		b, err := h.readAll(ctx, a, maxMetadata)
		if err != nil {
			return nil, err
		}
		if up, err := parseMetadata(b); err != nil || !groupMetadata(up) {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return b, nil
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		a, err := h.remoteFile(ctx, rp, p)
		if err != nil {
			return nil, err
		}
		return h.readAll(ctx, a, maxMetadata)
	case repo.Virtual:
		members, err := h.members(r, rp, p, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(r, h.allMembers(ctx, rp), artifactDirOf(dir), depth+1); err != nil {
				return nil, err
			}
		}
		snapshotDir := isSnapshot(path.Base(dir))
		var docs []*metadataDoc
		var raws [][]byte
		var firstErr error
		for _, m := range members {
			b, err := h.metadata(r, m, dir, depth+1, localOnly)
			if err != nil {
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			if snapshotDir {
				return b, nil // a snapshot's builds come from the first repository that has it
			}
			doc, err := parseMetadata(b)
			if err != nil {
				h.svc.Log.Warn("unreadable maven-metadata.xml skipped", "repository", m.Name, "path", p, "err", err)
				continue
			}
			docs, raws = append(docs, doc), append(raws, b)
		}
		switch len(docs) {
		case 0:
			if firstErr != nil {
				return nil, firstErr
			}
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		case 1:
			return raws[0], nil
		}
		return encodeMetadata(mergeMetadata(docs))
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// artifactDirOf is the artifact folder a metadata folder belongs to: a snapshot version's parent.
func artifactDirOf(dir string) string {
	if isSnapshot(path.Base(dir)) {
		return path.Dir(dir)
	}
	return dir
}

// mergeMetadata combines the artifact (or plugin group) metadata of several repositories.
func mergeMetadata(docs []*metadataDoc) *metadataDoc {
	out := &metadataDoc{GroupID: docs[0].GroupID, ArtifactID: docs[0].ArtifactID}
	versions := map[string]bool{}
	plugins := map[string]bool{}
	last := ""
	for _, d := range docs {
		if out.GroupID == "" {
			out.GroupID = d.GroupID
		}
		if out.ArtifactID == "" {
			out.ArtifactID = d.ArtifactID
		}
		for _, p := range d.Plugins {
			if !plugins[p.ArtifactID] {
				plugins[p.ArtifactID] = true
				out.Plugins = append(out.Plugins, p)
			}
		}
		if d.Versioning == nil {
			continue
		}
		for _, v := range d.Versioning.Versions {
			versions[v] = true
		}
		if d.Versioning.LastUpdated > last {
			last = d.Versioning.LastUpdated
		}
	}
	if len(versions) > 0 {
		vs := make([]string, 0, len(versions))
		for v := range versions {
			vs = append(vs, v)
		}
		t, err := time.Parse(timeFormat, last)
		if err != nil {
			t = time.Now()
		}
		out.Versioning = artifactMetadata(out.GroupID, out.ArtifactID, vs, t).Versioning
	}
	return out
}

// visibleVersions returns a filter for the files (one per version) of an artifact that the caller may
// read, so metadata lists only versions the caller can download; nil when the caller may read the whole repository.
func (h *handler) visibleVersions(r *http.Request, rp *repo.Repository) func(string) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	if e, ok := h.svc.Auth.(everywhere); ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil {
		return nil
	}
	return func(p string) bool { return h.svc.Auth.Authorize(r, rp, p, auth.Read) == nil }
}

func (h *handler) readAll(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	if a.Size > limit {
		return nil, fmt.Errorf("%s is too large (%d bytes)", a.Path, a.Size)
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

var errNotMetadata = errors.New("not Maven repository metadata")
