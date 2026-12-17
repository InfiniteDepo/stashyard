// SPDX-License-Identifier: Apache-2.0

package cargo

import (
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

// maxPublishMeta caps the JSON part of a publish request.
const maxPublishMeta = 1 << 20

// Hardening caps on reading an uploaded crate: what its tarball unpacks to (crates.io allows 512 MiB) and its number
// of entries. Variables for tests.
var (
	maxCrateUnpacked int64 = 512 << 20
	maxCrateEntries        = 50_000
)

// entry is a version's line in the index.
type entry struct {
	Name        string              `json:"name"`
	Vers        string              `json:"vers"`
	Deps        []dep               `json:"deps"`
	Cksum       string              `json:"cksum"`
	Features    map[string][]string `json:"features"`
	Features2   map[string][]string `json:"features2,omitempty"`
	Yanked      bool                `json:"yanked"`
	Links       *string             `json:"links"`
	V           int                 `json:"v,omitempty"`
	RustVersion string              `json:"rust_version,omitempty"`
}

type dep struct {
	Name            string   `json:"name"`
	Req             string   `json:"req"`
	Features        []string `json:"features"`
	Optional        bool     `json:"optional"`
	DefaultFeatures bool     `json:"default_features"`
	Target          *string  `json:"target"`
	Kind            string   `json:"kind"`
	Registry        *string  `json:"registry,omitempty"`
	Package         *string  `json:"package,omitempty"`
}

// meta is what a stored crate keeps as metadata: its index entry, and what search shows.
type meta struct {
	Entry       entry  `json:"entry"`
	Description string `json:"description,omitempty"`
}

// publishMeta is the JSON cargo publish sends.
type publishMeta struct {
	Name     string              `json:"name"`
	Vers     string              `json:"vers"`
	Features map[string][]string `json:"features"`
	Deps     []struct {
		Name               string   `json:"name"`
		VersionReq         string   `json:"version_req"`
		Features           []string `json:"features"`
		Optional           bool     `json:"optional"`
		DefaultFeatures    bool     `json:"default_features"`
		Target             *string  `json:"target"`
		Kind               string   `json:"kind"`
		Registry           *string  `json:"registry"`
		ExplicitNameInToml *string  `json:"explicit_name_in_toml"`
	} `json:"deps"`
	Description string  `json:"description"`
	License     string  `json:"license"`
	Links       *string `json:"links"`
	RustVersion string  `json:"rust_version"`
}

// toEntry builds the index entry of a publish, with features using the dep: and ? syntax in features2 as
// crates.io does, so older cargo versions can still read the index.
func (p *publishMeta) toEntry(cksum string) (entry, error) {
	e := entry{Name: p.Name, Vers: p.Vers, Cksum: cksum, Deps: []dep{}, Features: map[string][]string{}, Links: p.Links,
		RustVersion: p.RustVersion}
	for f, vals := range p.Features {
		if slices.ContainsFunc(vals, func(v string) bool { return strings.HasPrefix(v, "dep:") || strings.Contains(v, "?/") }) {
			if e.Features2 == nil {
				e.Features2 = map[string][]string{}
			}
			e.Features2[f] = vals
			e.V = 2
			continue
		}
		e.Features[f] = vals
	}
	for _, d := range p.Deps {
		if !validName(d.Name) || len(d.VersionReq) > 256 {
			return e, fmt.Errorf("invalid dependency %q", d.Name)
		}
		nd := dep{Name: d.Name, Req: d.VersionReq, Features: d.Features, Optional: d.Optional, DefaultFeatures: d.DefaultFeatures,
			Target: d.Target, Kind: d.Kind, Registry: d.Registry}
		if nd.Features == nil {
			nd.Features = []string{}
		}
		if nd.Kind == "" {
			nd.Kind = "normal"
		}
		if n := d.ExplicitNameInToml; n != nil && *n != "" && *n != d.Name { // a renamed dependency
			pkg := d.Name
			nd.Name, nd.Package = *n, &pkg
		}
		e.Deps = append(e.Deps, nd)
	}
	return e, nil
}

// publish handles cargo publish: a little-endian u32 length and the metadata JSON, then a u32 length and the
// .crate. The crate streams to storage, and must be a gzipped tarball of <name>-<version>/ with a Cargo.toml.
func (h *handler) publish(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: a token is needed to publish", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, "", auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	bad := func(msg string, args ...any) {
		h.fail(w, fmt.Errorf("%w: "+msg, append([]any{httpx.ErrBadRequest}, args...)...))
	}
	var n uint32
	if err := binary.Read(r.Body, binary.LittleEndian, &n); err != nil || n > maxPublishMeta {
		bad("invalid publish request")
		return
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r.Body, raw); err != nil {
		bad("invalid publish request")
		return
	}
	var pm publishMeta
	if err := json.Unmarshal(raw, &pm); err != nil {
		bad("invalid publish metadata: %v", err)
		return
	}
	ver, ok := version(pm.Vers)
	if !validName(pm.Name) || !ok {
		bad("invalid crate name or version %q %q", pm.Name, pm.Vers)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, pm.Name, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	if err := binary.Read(r.Body, binary.LittleEndian, &n); err != nil {
		bad("invalid publish request")
		return
	}
	if target.Local.MaxUploadSize > 0 && int64(n) > target.Local.MaxUploadSize {
		h.fail(w, fmt.Errorf("%w: the crate is larger than %d bytes", blob.ErrTooLarge, target.Local.MaxUploadSize))
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: int64(n)})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	if err := checkCrate(ctx, upl, pm.Name+"-"+pm.Vers+"/"); err != nil {
		if errors.Is(err, unpack.ErrTooLarge) {
			h.fail(w, err) // 413
			return
		}
		bad("%v", err)
		return
	}
	e, err := pm.toEntry(strings.TrimPrefix(upl.Digest, "sha256:"))
	if err != nil {
		bad("%v", err)
		return
	}
	if err := h.checkName(ctx, target, pm.Name); err != nil {
		h.fail(w, err)
		return
	}
	md, err := json.Marshal(meta{Entry: e, Description: truncate(pm.Description, 1000)})
	if err != nil {
		h.fail(w, err)
		return
	}
	var licenses []string
	if l := strings.TrimSpace(pm.License); l != "" && !strings.ContainsAny(l, " /") {
		licenses = []string{l}
	}
	p := cratePath(pm.Name, ver)
	a, err := h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/gzip",
		Overwrite: target.Local.CanOverwrite(p), Metadata: md, Package: &artifact.Package{PURL: purlOf(pm.Name, ver), Licenses: licenses},
		UploadedBy: h.svc.Auth.Actor(r)})
	if errors.Is(err, artifact.ErrExists) {
		old, gerr := h.svc.Artifacts.Get(ctx, target.ID, p)
		if gerr != nil || old.Digest != upl.Digest {
			h.fail(w, fmt.Errorf("%w: crate %s@%s already exists", artifact.ErrExists, pm.Name, ver))
			return
		}
		a, err = old, nil // the same crate again: a retried publish
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("crate published", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	httpx.JSON(w, http.StatusOK, map[string]any{"warnings": map[string][]string{"invalid_categories": {}, "invalid_badges": {}, "other": {}}})
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// checkName refuses a crate whose name differs from a stored crate's in case or in - and _ only (crates.io
// treats them as one name): both are kept in the same folder.
func (h *handler) checkName(ctx context.Context, rp *repo.Repository, name string) error {
	page, err := h.svc.Artifacts.ListAt(ctx, rp.ID, fold(name)+"/", 2, "", 1)
	if err != nil || len(page) == 0 {
		return err
	}
	var m meta
	if json.Unmarshal(page[0].Metadata, &m) == nil && m.Entry.Name != "" && m.Entry.Name != name {
		return fmt.Errorf("%w: crate %s is published here as %s", artifact.ErrExists, name, m.Entry.Name)
	}
	return nil
}

// checkCrate checks that an uploaded crate is a gzipped tarball whose entries are all under dir, with a Cargo.toml.
func checkCrate(ctx context.Context, upl *blob.Upload, dir string) error {
	rc, err := upl.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	return readCrate(rc, dir)
}

// readCrate checks that r is a gzipped tarball whose entries are all under dir, with a Cargo.toml, reading it
// within maxCrateUnpacked and maxCrateEntries.
func readCrate(r io.Reader, dir string) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return errors.New("the crate is not gzipped")
	}
	tr := unpack.NewTar(zr, maxCrateUnpacked, maxCrateEntries)
	manifest := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, unpack.ErrTooLarge) {
			return err
		}
		if err != nil {
			return fmt.Errorf("the crate is not a valid tarball: %w", err)
		}
		if !strings.HasPrefix(hdr.Name, dir) {
			return fmt.Errorf("the crate holds %s, outside %s", hdr.Name, dir)
		}
		manifest = manifest || hdr.Name == dir+"Cargo.toml"
	}
	if !manifest {
		return fmt.Errorf("the crate has no %sCargo.toml", dir)
	}
	return nil
}

// yank marks a version yanked (or not): its index entry says so and cargo stops resolving to it, but it can still
// be downloaded, for existing lockfiles.
func (h *handler) yank(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, ver string, yanked bool) {
	v, ok := version(ver)
	if !validName(name) || !ok {
		h.fail(w, fmt.Errorf("%w: crate %s@%s", httpx.ErrNotFound, name, ver))
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, name, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	ctx := r.Context()
	p := cratePath(name, v)
	a, err := h.svc.Artifacts.Get(ctx, target.ID, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	var m meta
	if err := json.Unmarshal(a.Metadata, &m); err != nil {
		h.fail(w, fmt.Errorf("crate %s metadata: %w", p, err))
		return
	}
	m.Entry.Yanked = yanked
	md, err := json.Marshal(m)
	if err == nil {
		_, err = h.svc.Artifacts.SetMetadata(ctx, target.ID, p, a.Digest, md)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	action := "crate.yank"
	if !yanked {
		action = "crate.unyank"
	}
	h.svc.Log.Info("crate yank changed", "repo", target.Name, "path", p, "yanked", yanked)
	h.svc.Audit.Audit(r, action, target.Name+"/"+p, true, nil)
	httpx.JSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// deployTarget resolves where a publish goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		target, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		rp = target
	}
	if rp.Kind != repo.Local || rp.Format != Name {
		return nil, fmt.Errorf("%w: %s is a %s repository", httpx.ErrMethod, rp.Name, rp.Kind)
	}
	return rp, nil
}
