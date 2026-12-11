// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Media types the registry knows how to read references from. Other manifest types are stored as they are.
const (
	mediaOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	mediaOCIIndex       = "application/vnd.oci.image.index.v1+json"
	mediaDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	mediaDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
)

// manifestAccept is sent upstream so registries return any current manifest type instead of converting.
var manifestAccept = strings.Join([]string{mediaOCIIndex, mediaOCIManifest, mediaDockerList, mediaDockerManifest,
	"application/vnd.docker.distribution.manifest.v1+prettyjws", "application/json"}, ", ")

type descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	URLs         []string          `json:"urls,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	Platform     json.RawMessage   `json:"platform,omitempty"`
}

type manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        *descriptor       `json:"config"`
	Layers        []descriptor      `json:"layers"`
	Manifests     []descriptor      `json:"manifests"`
	Subject       *descriptor       `json:"subject"`
	Annotations   map[string]string `json:"annotations"`
}

// manifestMeta is what a _manifests artifact keeps in its metadata: enough to answer the referrers API and to
// walk references (cleanup, scanning) without reading the blob.
type manifestMeta struct {
	MediaType    string            `json:"mediaType"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Subject      string            `json:"subject,omitempty"`
	Blobs        []string          `json:"blobs,omitempty"`
	Manifests    []string          `json:"manifests,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// tagMeta is the metadata of a _tags artifact.
type tagMeta struct {
	Digest    string `json:"digest"`
	MediaType string `json:"mediaType"`
}

// parseManifest reads a manifest's references. contentType is the request's Content-Type; it wins over the
// body's mediaType field, which must agree if present.
func parseManifest(body []byte, contentType string) (*manifest, manifestMeta, error) {
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, manifestMeta{}, errCode{http.StatusBadRequest, "MANIFEST_INVALID", "the manifest is not valid JSON: " + err.Error()}
	}
	mt := strings.TrimSpace(strings.Split(contentType, ";")[0])
	switch {
	case mt == "" && m.MediaType == "":
		return nil, manifestMeta{}, errCode{http.StatusBadRequest, "MANIFEST_INVALID", "send the manifest's media type as Content-Type"}
	case mt == "":
		mt = m.MediaType
	case m.MediaType != "" && m.MediaType != mt:
		return nil, manifestMeta{}, errCode{http.StatusBadRequest, "MANIFEST_INVALID",
			fmt.Sprintf("Content-Type %s does not match the manifest's mediaType %s", mt, m.MediaType)}
	}
	switch mt {
	case mediaOCIManifest, mediaOCIIndex, mediaDockerManifest, mediaDockerList:
	default:
		return nil, manifestMeta{}, errCode{http.StatusBadRequest, "MANIFEST_INVALID", "unsupported manifest media type " + mt}
	}
	meta := manifestMeta{MediaType: mt, ArtifactType: m.ArtifactType, Annotations: m.Annotations}
	if m.Subject != nil {
		if !validDigest(m.Subject.Digest) {
			return nil, meta, errCode{http.StatusBadRequest, "MANIFEST_INVALID", "subject has no valid digest"}
		}
		meta.Subject = m.Subject.Digest
	}
	if m.Config != nil {
		if meta.ArtifactType == "" && mt == mediaOCIManifest {
			meta.ArtifactType = m.Config.MediaType
		}
		meta.Blobs = append(meta.Blobs, m.Config.Digest)
	}
	for _, l := range m.Layers {
		if len(l.URLs) == 0 { // foreign layers live elsewhere
			meta.Blobs = append(meta.Blobs, l.Digest)
		}
	}
	for _, c := range m.Manifests {
		meta.Manifests = append(meta.Manifests, c.Digest)
	}
	for _, d := range append(append([]string{}, meta.Blobs...), meta.Manifests...) {
		if !validDigest(d) {
			return nil, meta, errCode{http.StatusBadRequest, "MANIFEST_INVALID", fmt.Sprintf("reference %q is not a sha256 digest", d)}
		}
	}
	return &m, meta, nil
}

// withoutForeignLayers returns the manifest without its foreign layers (layers with URLs, such as Windows base
// layers), which the registry does not hold and the scanner cannot read.
func withoutForeignLayers(raw []byte, man *manifest) ([]byte, error) {
	if !slices.ContainsFunc(man.Layers, func(l descriptor) bool { return len(l.URLs) > 0 }) {
		return raw, nil
	}
	var doc map[string]json.RawMessage
	var layers []json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(doc["layers"], &layers); err != nil {
		return nil, err
	}
	kept := layers[:0]
	for i, l := range layers {
		if len(man.Layers[i].URLs) == 0 {
			kept = append(kept, l)
		}
	}
	var err error
	if doc["layers"], err = json.Marshal(kept); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (h *handler) getManifest(w http.ResponseWriter, r *http.Request, t *target) {
	if err := h.authorize(r, t.rp, t.manifestPath(), auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	a, err := h.findManifest(r, t.rp, t.image, t.ref, 0)
	if err != nil {
		h.fail(w, r, unknown(err, "MANIFEST_UNKNOWN", "manifest "+t.ref))
		return
	}
	if !h.gate(w, r, t, a) {
		return
	}
	w.Header().Set("Docker-Content-Digest", a.Digest)
	format.StreamArtifact(w, r, h.svc, a)
}

// gate applies the vulnerability policy of the repository the client asked for to a manifest pull. An image is
// content-scanned before its manifest is first served (requirements §6), fetching layers a remote has not cached
// yet; a refusal is a registry error the client shows.
func (h *handler) gate(w http.ResponseWriter, r *http.Request, t *target, a *artifact.Artifact) bool {
	g := h.svc.Gate
	if g == nil {
		return true
	}
	ctx := r.Context()
	d, err := g.CheckImage(ctx, t.rp, a.Path, a.Digest, a.ContentType, func(ctx context.Context) (*vuln.Image, error) {
		body, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
		if err != nil {
			return nil, err
		}
		defer func() { _ = body.Close() }()
		raw, err := io.ReadAll(io.LimitReader(body, maxManifestSize))
		if err != nil {
			return nil, err
		}
		man, m, err := parseManifest(raw, a.ContentType)
		if err != nil {
			return nil, err
		}
		cfgType := ""
		if man.Config != nil {
			cfgType = man.Config.MediaType
		}
		digest := a.Digest
		if raw, err = withoutForeignLayers(raw, man); err != nil {
			return nil, err
		} else if d := digestOf(raw); d != a.Digest {
			digest = d // the scanner sees a manifest without the layers stored elsewhere
		}
		return &vuln.Image{Digest: digest, MediaType: a.ContentType, ConfigMediaType: cfgType, Manifest: raw, Blobs: m.Blobs,
			Open: func(ctx context.Context, digest string) (io.ReadCloser, error) {
				b, err := h.findBlob(r.WithContext(ctx), t.rp, t.image, digest, 0)
				if err != nil {
					return nil, err
				}
				return h.svc.Blobs.Open(ctx, b.Digest, b.Size, 0, b.Size)
			}}, nil
	})
	if err == nil && d == nil {
		d, err = g.Check(ctx, t.rp, a)
	}
	if err != nil {
		h.svc.Log.Error("vulnerability check failed; refusing the pull", "repository", t.rp.Name, "path", a.Path, "err", err)
		h.fail(w, r, errCode{http.StatusServiceUnavailable, "UNAVAILABLE", "vulnerability check unavailable; try again"})
		return false
	}
	if d != nil {
		sep := ":"
		if validDigest(t.ref) {
			sep = "@"
		}
		d.Name = t.rp.Name + "/" + t.image + sep + t.ref
	}
	if msg, blocked := g.Verdict(r, t.rp, a.Path, a.Digest, d); blocked {
		w.Header().Set("X-Stashyard-Blocked", "vulnerability-policy")
		h.fail(w, r, detailed{errCode{http.StatusForbidden, "DENIED", msg}, d})
		return false
	}
	return true
}

// manifestPath is where a reference lives: a digest in _manifests, a tag in _tags.
func manifestPath(image, ref string) string {
	if validDigest(ref) {
		return image + "/" + dirManifests + "/" + ref
	}
	return image + "/" + dirTags + "/" + ref
}

// findManifest resolves a tag or digest in rp: from storage, the upstream, or the members of a virtual repository
// the caller may read.
func (h *handler) findManifest(r *http.Request, rp *repo.Repository, image, ref string, depth int) (*artifact.Artifact, error) {
	switch rp.Kind {
	case repo.Remote:
		return h.remoteManifest(r.Context(), rp, image, ref)
	case repo.Virtual:
		return h.inMembers(r, rp, refPath(image, ref), depth, func(m *repo.Repository) (*artifact.Artifact, error) {
			return h.findManifest(r, m, image, ref, depth+1)
		})
	}
	return h.svc.Artifacts.Get(r.Context(), rp.ID, manifestPath(image, ref))
}

// inMembers returns the first member's answer, skipping members the caller may not read at path.
func (h *handler) inMembers(r *http.Request, rp *repo.Repository, path string, depth int, find func(*repo.Repository) (*artifact.Artifact, error)) (*artifact.Artifact, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var firstErr error
	for _, name := range rp.Virtual.Members {
		m, err := h.svc.Repos.Get(r.Context(), name)
		if err != nil || m.Format != Name || h.authorize(r, m, path, auth.Read) != nil {
			continue
		}
		a, err := find(m)
		if err == nil {
			return a, nil
		}
		if !isNotFound(err) && !errors.Is(err, remote.ErrAuth) && firstErr == nil { // a member we cannot reach is skipped
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, path)
}

// deployTarget returns the local repository a push goes to: rp itself, or a virtual repository's default deploy
// target, after checking the caller may deploy to it.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository, path string) (*repo.Repository, error) {
	if err := h.authorize(r, rp, path, auth.Deploy); err != nil {
		return nil, err
	}
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			return nil, errCode{http.StatusMethodNotAllowed, "UNSUPPORTED", "virtual repository " + rp.Name + " has no default deploy target"}
		}
		target, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		if err := h.authorize(r, target, path, auth.Deploy); err != nil {
			return nil, err
		}
		rp = target
	}
	if rp.Kind != repo.Local {
		return nil, errCode{http.StatusMethodNotAllowed, "UNSUPPORTED", rp.Name + " is a " + string(rp.Kind) + " repository; push to a local one"}
	}
	return rp, nil
}

func (h *handler) putManifest(w http.ResponseWriter, r *http.Request, t *target) {
	ctx := r.Context()
	rp, err := h.deployTarget(r, t.rp, t.manifestPath())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxManifestSize+1))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if len(body) > maxManifestSize {
		h.fail(w, r, errCode{http.StatusRequestEntityTooLarge, "SIZE_INVALID", "manifests are limited to 4 MiB"})
		return
	}
	digest := digestOf(body)
	tag := ""
	if validDigest(t.ref) {
		if t.ref != digest {
			h.fail(w, r, errCode{http.StatusBadRequest, "DIGEST_INVALID", "the manifest's digest is " + digest})
			return
		}
	} else {
		tag = t.ref
	}
	_, meta, err := parseManifest(body, r.Header.Get("Content-Type"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// Everything the manifest references must already be in this image, so pulls never miss a part. Touching the
	// parts also makes a cleanup planned before this push skip them.
	refs := make([]string, 0, len(meta.Blobs)+len(meta.Manifests))
	for _, d := range meta.Blobs {
		refs = append(refs, t.image+"/"+dirBlobs+"/"+d)
	}
	for _, d := range meta.Manifests {
		refs = append(refs, t.image+"/"+dirManifests+"/"+d)
	}
	missing, err := h.svc.Artifacts.Touch(ctx, rp.ID, refs)
	if err == nil && len(missing) > 0 && t.rp.Kind == repo.Virtual {
		missing, err = h.adopt(r, t.rp, rp, missing)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if len(missing) > 0 {
		what := "blob " + path.Base(missing[0]) + " referenced by the manifest"
		if strings.Contains(missing[0], "/"+dirManifests+"/") {
			what = "manifest " + path.Base(missing[0]) + " referenced by the index"
		}
		h.fail(w, r, errCode{http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", what + " is not in this image; push it first"})
		return
	}
	immutable := func() error {
		if old, err := h.svc.Artifacts.Get(ctx, rp.ID, t.path(dirTags, tag)); err == nil && old.Digest != digest {
			return errCode{http.StatusConflict, "DENIED",
				fmt.Sprintf("tag %s already points at %s and repository %s does not allow overwrites", tag, old.Digest, rp.Name)}
		}
		return nil
	}
	if tag != "" && !rp.Local.AllowOverwrite {
		if err := immutable(); err != nil {
			h.fail(w, r, err)
			return
		}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(body), blob.Expect{Digest: digest, Size: int64(len(body))})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	actor := h.svc.Auth.Actor(r)
	if _, err := h.svc.Artifacts.Put(ctx, rp.ID, t.path(dirManifests, digest), u, artifact.PutOptions{
		ContentType: meta.MediaType, Overwrite: true, Metadata: metaJSON, UploadedBy: actor,
	}); err != nil {
		h.fail(w, r, err)
		return
	}
	if tag != "" {
		err := h.tagManifest(ctx, rp.ID, t.image, tag, digest, meta.MediaType, actor, rp.Local.AllowOverwrite)
		if errors.Is(err, artifact.ErrExists) {
			err = immutable() // a concurrent push set the tag first: fine if to the same manifest
		}
		if err != nil {
			h.fail(w, r, err)
			return
		}
	}
	h.svc.Log.Info("manifest pushed", "repo", rp.Name, "image", t.image, "ref", t.ref, "digest", digest)
	h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+t.path(dirManifests, digest), true,
		map[string]any{"digest": digest, "tag": tag, "mediaType": meta.MediaType})
	w.Header().Set("Location", "/v2/"+t.rp.Name+"/"+t.image+"/manifests/"+digest)
	w.Header().Set("Docker-Content-Digest", digest)
	if meta.Subject != "" {
		w.Header().Set("OCI-Subject", meta.Subject)
	}
	w.WriteHeader(http.StatusCreated)
}

// adopt links into the deploy target the parts of a push through a virtual repository that the client found in
// another member (a blob it was told exists, so did not upload), with whatever those parts reference in turn.
// It returns the paths still missing.
func (h *handler) adopt(r *http.Request, virt, target *repo.Repository, missing []string) ([]string, error) {
	ctx := r.Context()
	var members []*repo.Repository
	for _, name := range virt.Virtual.Members {
		m, err := h.svc.Repos.Get(ctx, name)
		if err == nil && m.Format == Name && m.Kind == repo.Local && m.ID != target.ID {
			members = append(members, m)
		}
	}
	var still []string
	queue := slices.Clone(missing)
	seen := map[string]bool{}
	for len(queue) > 0 && len(seen) < 10000 {
		p := queue[0]
		queue = queue[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		var found *artifact.Artifact
		for _, m := range members {
			if h.authorize(r, m, p, auth.Read) != nil {
				continue
			}
			if a, err := h.svc.Artifacts.Get(ctx, m.ID, p); err == nil {
				found = a
				break
			}
		}
		if found == nil {
			still = append(still, p)
			continue
		}
		if _, err := h.svc.Artifacts.Link(ctx, target.ID, p, found.Digest, artifact.PutOptions{
			ContentType: found.ContentType, Overwrite: true, Metadata: found.Metadata, UploadedBy: h.svc.Auth.Actor(r),
		}); err != nil {
			return nil, err
		}
		image, dir, _, _ := splitStored(p)
		var m manifestMeta
		if dir != dirManifests || json.Unmarshal(found.Metadata, &m) != nil {
			continue
		}
		var refs []string
		for _, d := range m.Blobs {
			refs = append(refs, image+"/"+dirBlobs+"/"+d)
		}
		for _, d := range m.Manifests {
			refs = append(refs, image+"/"+dirManifests+"/"+d)
		}
		more, err := h.svc.Artifacts.Touch(ctx, target.ID, refs)
		if err != nil {
			return nil, err
		}
		queue = append(queue, more...)
	}
	return still, nil
}

// tagManifest points tag at a stored manifest.
func (h *handler) tagManifest(ctx context.Context, repoID int64, image, tag, digest, mediaType, actor string, overwrite bool) error {
	tm, err := json.Marshal(tagMeta{Digest: digest, MediaType: mediaType})
	if err != nil {
		return err
	}
	_, err = h.svc.Artifacts.Link(ctx, repoID, image+"/"+dirTags+"/"+tag, digest, artifact.PutOptions{
		ContentType: mediaType, Overwrite: overwrite, Metadata: tm, UploadedBy: actor,
	})
	return err
}

// deleteManifest deletes a tag, or a manifest and every tag pointing at it.
func (h *handler) deleteManifest(w http.ResponseWriter, r *http.Request, t *target) {
	ctx := r.Context()
	if err := h.authorize(r, t.rp, t.manifestPath(), auth.Delete); err != nil {
		h.fail(w, r, err)
		return
	}
	if t.rp.Kind != repo.Local {
		h.fail(w, r, errCode{http.StatusMethodNotAllowed, "UNSUPPORTED", "delete from the local repository instead"})
		return
	}
	if !validDigest(t.ref) {
		if err := h.svc.Artifacts.Delete(ctx, t.rp.ID, t.path(dirTags, t.ref)); err != nil {
			h.fail(w, r, unknown(err, "MANIFEST_UNKNOWN", "tag "+t.ref))
			return
		}
	} else {
		tags, err := h.allUnder(ctx, t.rp.ID, t.image+"/"+dirTags+"/")
		if err != nil {
			h.fail(w, r, err)
			return
		}
		for _, a := range tags {
			if a.Digest == t.ref {
				if err := h.svc.Artifacts.Delete(ctx, t.rp.ID, a.Path); err != nil && !isNotFound(err) {
					h.fail(w, r, err)
					return
				}
			}
		}
		if err := h.svc.Artifacts.Delete(ctx, t.rp.ID, t.path(dirManifests, t.ref)); err != nil {
			h.fail(w, r, unknown(err, "MANIFEST_UNKNOWN", "manifest "+t.ref))
			return
		}
	}
	h.svc.Audit.Audit(r, "artifact.delete", t.rp.Name+"/"+manifestPath(t.image, t.ref), true, nil)
	w.WriteHeader(http.StatusAccepted)
}

// allUnder lists every artifact under prefix.
func (h *handler) allUnder(ctx context.Context, repoID int64, prefix string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, repoID, prefix, after, 1000)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// tagNames lists an image's tags in rp (and its members, for a virtual repository).
func (h *handler) tagNames(r *http.Request, rp *repo.Repository, image string, depth int, into map[string]bool) error {
	switch rp.Kind {
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil
		}
		for _, name := range rp.Virtual.Members {
			m, err := h.svc.Repos.Get(r.Context(), name)
			if err != nil || m.Format != Name || h.authorize(r, m, image+"/"+dirTags, auth.Read) != nil {
				continue
			}
			if err := h.tagNames(r, m, image, depth+1, into); err != nil {
				return err
			}
		}
		return nil
	case repo.Remote:
		if names, err := h.remoteTags(r.Context(), rp, image); err == nil {
			for _, n := range names {
				into[n] = true
			}
		} else {
			h.svc.Log.Warn("upstream tag list failed; listing cached tags", "repo", rp.Name, "image", image, "err", err)
		}
	}
	prefix := image + "/" + dirTags + "/"
	tags, err := h.allUnder(r.Context(), rp.ID, prefix)
	if err != nil {
		return err
	}
	for _, a := range tags {
		into[strings.TrimPrefix(a.Path, prefix)] = true
	}
	return nil
}

func (h *handler) listTags(w http.ResponseWriter, r *http.Request, t *target) {
	if err := h.authorize(r, t.rp, t.image+"/"+dirTags, auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	set := map[string]bool{}
	if err := h.tagNames(r, t.rp, t.image, 0, set); err != nil {
		h.fail(w, r, err)
		return
	}
	names := make([]string, 0, len(set))
	last := r.URL.Query().Get("last")
	for n := range set {
		if n > last {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if s := r.URL.Query().Get("n"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			h.fail(w, r, errCode{http.StatusBadRequest, "PAGINATION_NUMBER_INVALID", "n must be a non-negative number"})
			return
		}
		if n < len(names) {
			names = names[:n]
			if n > 0 {
				q := url.Values{"n": {s}, "last": {names[n-1]}}
				w.Header().Set("Link", fmt.Sprintf(`</v2/%s/%s/tags/list?%s>; rel="next"`, t.rp.Name, t.image, q.Encode()))
			}
		}
	}
	writeJSON(w, http.StatusOK, "application/json", struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}{t.rp.Name + "/" + t.image, names})
}

// referrers lists the manifests whose subject is the given digest, as an OCI image index.
func (h *handler) referrers(w http.ResponseWriter, r *http.Request, t *target) {
	if err := h.authorize(r, t.rp, t.manifestPath(), auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	filter := r.URL.Query().Get("artifactType")
	out := []descriptor{}
	seen := map[string]bool{}
	var collect func(rp *repo.Repository, depth int) error
	collect = func(rp *repo.Repository, depth int) error {
		if rp.Kind == repo.Virtual {
			if depth >= maxVirtualDepth {
				return nil
			}
			for _, name := range rp.Virtual.Members {
				m, err := h.svc.Repos.Get(r.Context(), name)
				if err != nil || m.Format != Name || h.authorize(r, m, t.manifestPath(), auth.Read) != nil {
					continue
				}
				if err := collect(m, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		list, err := h.svc.Artifacts.BySubject(r.Context(), rp.ID, t.image+"/"+dirManifests+"/", t.ref, 1000)
		if err != nil {
			return err
		}
		for _, a := range list {
			var m manifestMeta
			if err := json.Unmarshal(a.Metadata, &m); err != nil || seen[a.Digest] {
				continue
			}
			if filter != "" && m.ArtifactType != filter {
				continue
			}
			seen[a.Digest] = true
			out = append(out, descriptor{MediaType: m.MediaType, Digest: a.Digest, Size: a.Size,
				ArtifactType: m.ArtifactType, Annotations: m.Annotations})
		}
		return nil
	}
	if err := collect(t.rp, 0); err != nil {
		h.fail(w, r, err)
		return
	}
	if filter != "" {
		w.Header().Set("OCI-Filters-Applied", "artifactType")
	}
	writeJSON(w, http.StatusOK, mediaOCIIndex, struct {
		SchemaVersion int          `json:"schemaVersion"`
		MediaType     string       `json:"mediaType"`
		Manifests     []descriptor `json:"manifests"`
	}{2, mediaOCIIndex, out})
}

func writeJSON(w http.ResponseWriter, status int, contentType string, v any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
