// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- npm's legacy shasum, checked alongside sha512 and sha256
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultMaxPublish bounds a publish request (the tarball travels base64-encoded inside JSON) when the repository
// sets no upload limit.
const defaultMaxPublish = 512 << 20

// publishBody is what npm publish, deprecate and unpublish send.
type publishBody struct {
	Name        string                     `json:"name"`
	DistTags    map[string]string          `json:"dist-tags"`
	Versions    map[string]json.RawMessage `json:"versions"`
	Attachments map[string]struct {
		Data   string `json:"data"`
		Length int64  `json:"length"`
	} `json:"_attachments"`
}

// versionDoc is the part of a version document the registry checks.
type versionDoc struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	License any    `json:"license"`
	Dist    struct {
		Shasum    string `json:"shasum"`
		Integrity string `json:"integrity"`
	} `json:"dist"`
}

// localTarget returns the local repository writes to rp go to, after checking the caller may perform action.
func (h *handler) localTarget(r *http.Request, rp *repo.Repository, name string, action auth.Action) (*repo.Repository, error) {
	if err := h.authorize(r, rp, name, action); err != nil {
		return nil, err
	}
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		target, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		if err := h.authorize(r, target, name, action); err != nil {
			return nil, err
		}
		rp = target
	}
	if rp.Kind != repo.Local {
		return nil, fmt.Errorf("%w: %s is a %s repository; publish to a local one", httpx.ErrMethod, rp.Name, rp.Kind)
	}
	return rp, nil
}

// put handles a PUT of a packument: a publish when it carries tarballs, otherwise an update (deprecations,
// dist-tags, removed versions).
func (h *handler) put(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	target, err := h.localTarget(r, rp, name, auth.Deploy)
	if err != nil {
		h.fail(w, err)
		return
	}
	limit := int64(defaultMaxPublish)
	if target.Local.MaxUploadSize > 0 {
		limit = target.Local.MaxUploadSize*4/3 + 1<<20
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		h.fail(w, err)
		return
	}
	if int64(len(raw)) > limit {
		h.fail(w, fmt.Errorf("%w: the publish request is larger than %d bytes", blob.ErrTooLarge, limit))
		return
	}
	var body publishBody
	if err := json.Unmarshal(raw, &body); err != nil {
		h.fail(w, fmt.Errorf("%w: invalid JSON: %w", httpx.ErrBadRequest, err))
		return
	}
	if body.Name != name {
		h.fail(w, fmt.Errorf("%w: the document names %q, the URL %q", httpx.ErrBadRequest, body.Name, name))
		return
	}
	err = h.svc.Lock(r.Context(), func() error {
		if len(body.Attachments) > 0 {
			return h.publish(r, target, name, &body)
		}
		return h.update(r, target, name, &body)
	}, "npm", target.Name, name)
	if err != nil {
		h.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"ok": true, "id": name})
}

// publish stores the versions a publish request carries, with their tarballs, and applies its dist-tags.
func (h *handler) publish(r *http.Request, rp *repo.Repository, name string, body *publishBody) error {
	ctx := r.Context()
	if len(body.Versions) == 0 {
		return fmt.Errorf("%w: no versions to publish", httpx.ErrBadRequest)
	}
	type staged struct {
		version string
		doc     json.RawMessage
		data    []byte
		meta    versionDoc
	}
	var todo []staged
	for v, doc := range body.Versions {
		var vd versionDoc
		if err := json.Unmarshal(doc, &vd); err != nil || vd.Version != v || vd.Name != name {
			return fmt.Errorf("%w: version %s must name %s@%s", httpx.ErrBadRequest, v, name, v)
		}
		if strings.ContainsAny(v, "/\\") || v == "" || len(v) > 256 {
			return fmt.Errorf("%w: invalid version %q", httpx.ErrBadRequest, v)
		}
		att, ok := body.Attachments[baseName(name)+"-"+v+".tgz"]
		if !ok {
			att, ok = body.Attachments[name+"-"+v+".tgz"]
		}
		if !ok {
			return fmt.Errorf("%w: no tarball attached for %s", httpx.ErrBadRequest, v)
		}
		data, err := base64.StdEncoding.DecodeString(att.Data)
		if err != nil {
			return fmt.Errorf("%w: tarball of %s is not base64", httpx.ErrBadRequest, v)
		}
		if att.Length > 0 && int64(len(data)) != att.Length {
			return fmt.Errorf("%w: tarball of %s has %d bytes, the request says %d", blob.ErrSizeMismatch, v, len(data), att.Length)
		}
		if err := checkIntegrity(data, vd.Dist.Shasum, vd.Dist.Integrity); err != nil {
			return fmt.Errorf("tarball of %s: %w", v, err)
		}
		if !rp.Local.AllowOverwrite {
			if _, err := h.svc.Artifacts.Get(ctx, rp.ID, tarballPath(name, v)); err == nil {
				return fmt.Errorf("%w: %s@%s is already published; publish a new version", httpx.ErrConflict, name, v)
			}
		}
		todo = append(todo, staged{v, doc, data, vd})
	}
	actor := h.svc.Auth.Actor(r)
	now := time.Now().UTC()
	for _, s := range todo {
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(s.data), blob.Expect{Size: int64(len(s.data))})
		if err != nil {
			return err
		}
		doc, err := withTarball(s.doc, "")
		if err != nil {
			return err
		}
		if _, err := h.svc.Artifacts.Put(ctx, rp.ID, tarballPath(name, s.version), u, artifact.PutOptions{
			ContentType: "application/octet-stream", Overwrite: rp.Local.AllowOverwrite, Metadata: doc,
			Package:    &artifact.Package{PURL: purlOf(name, s.version), Licenses: licensesOf(s.meta.License), PublishedAt: &now},
			UploadedBy: actor,
		}); err != nil {
			return err
		}
		h.svc.Log.Info("npm package published", "repo", rp.Name, "package", name, "version", s.version)
		h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+tarballPath(name, s.version), true,
			map[string]any{"package": name, "version": s.version, "digest": u.Digest})
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	tags, err := h.readDistTags(ctx, rp, name)
	if err != nil {
		return err
	}
	for t, v := range body.DistTags {
		if _, ok := body.Versions[v]; ok {
			tags[t] = v
		}
	}
	if _, ok := tags["latest"]; !ok && len(todo) == 1 {
		tags["latest"] = todo[0].version
	}
	return h.writeDistTags(ctx, rp, name, tags, actor)
}

// update applies a packument PUT without tarballs: deprecation messages, dist-tags, and versions left out of the
// document are unpublished (which needs the delete permission).
func (h *handler) update(r *http.Request, rp *repo.Repository, name string, body *publishBody) error {
	ctx := r.Context()
	pk, err := h.localPackument(ctx, rp, name)
	if err != nil {
		return err
	}
	actor := h.svc.Auth.Actor(r)
	for v, stored := range pk.Versions {
		doc, ok := body.Versions[v]
		if !ok {
			if err := h.authorize(r, rp, name, auth.Delete); err != nil {
				return err
			}
			if err := h.deleteVersion(r, rp, name, v); err != nil {
				return err
			}
			continue
		}
		changed, newDoc, err := deprecation(stored, doc)
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		a, err := h.svc.Artifacts.Get(ctx, rp.ID, tarballPath(name, v))
		if err != nil {
			return err
		}
		if _, err := h.svc.Artifacts.Link(ctx, rp.ID, a.Path, a.Digest, artifact.PutOptions{
			ContentType: a.ContentType, Overwrite: true, Metadata: newDoc,
			Package:    &artifact.Package{PURL: a.PURL, Licenses: a.Licenses, PublishedAt: a.PublishedAt},
			UploadedBy: a.UploadedBy,
		}); err != nil {
			return err
		}
		h.svc.Audit.Audit(r, "artifact.update", rp.Name+"/"+a.Path, true, map[string]any{"deprecated": string(newDoc) != string(stored)})
	}
	if body.DistTags != nil {
		tags := map[string]string{}
		for t, v := range body.DistTags {
			if _, ok := body.Versions[v]; ok {
				tags[t] = v
			}
		}
		return h.writeDistTags(ctx, rp, name, tags, actor)
	}
	return nil
}

// deprecation carries a version's "deprecated" message from the new document onto the stored one. Other changes
// to published versions are ignored: their content is immutable.
func deprecation(stored, doc json.RawMessage) (bool, json.RawMessage, error) {
	var oldM, newM map[string]json.RawMessage
	if err := json.Unmarshal(stored, &oldM); err != nil {
		return false, nil, err
	}
	if err := json.Unmarshal(doc, &newM); err != nil {
		return false, nil, fmt.Errorf("%w: invalid version document", httpx.ErrBadRequest)
	}
	before, after := oldM["deprecated"], newM["deprecated"]
	var msg string
	if after != nil {
		_ = json.Unmarshal(after, &msg)
	}
	if msg == "" {
		after = nil
	}
	if bytes.Equal(before, after) {
		return false, nil, nil
	}
	if after == nil {
		delete(oldM, "deprecated")
	} else {
		oldM["deprecated"] = after
	}
	out, err := json.Marshal(oldM)
	return true, out, err
}

// deleteVersion removes a version's tarball.
func (h *handler) deleteVersion(r *http.Request, rp *repo.Repository, name, version string) error {
	p := tarballPath(name, version)
	if err := h.svc.Artifacts.Delete(r.Context(), rp.ID, p); err != nil && !isNotFound(err) {
		return err
	}
	h.svc.Log.Info("npm version unpublished", "repo", rp.Name, "package", name, "version", version)
	h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+p, true, nil)
	return nil
}

// unpublishAll removes every version of a package and its dist-tags.
func (h *handler) unpublishAll(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	target, err := h.localTarget(r, rp, name, auth.Delete)
	if err != nil {
		h.fail(w, err)
		return
	}
	err = h.svc.Lock(r.Context(), func() error {
		pk, err := h.localPackument(r.Context(), target, name)
		if err != nil {
			return err
		}
		for v := range pk.Versions {
			if err := h.deleteVersion(r, target, name, v); err != nil {
				return err
			}
		}
		err = h.svc.Artifacts.Delete(r.Context(), target.ID, name+"/"+dirMeta+"/"+fileDistTags)
		if isNotFound(err) {
			err = nil
		}
		return err
	}, "npm", target.Name, name)
	if err != nil {
		h.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
}

// deleteTarball removes one tarball (npm unpublish name@version sends this after updating the packument).
func (h *handler) deleteTarball(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, file string) {
	target, err := h.localTarget(r, rp, name, auth.Delete)
	if err != nil {
		h.fail(w, err)
		return
	}
	if err := h.svc.Artifacts.Delete(r.Context(), target.ID, name+"/-/"+file); err != nil && !isNotFound(err) {
		h.fail(w, err)
		return
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+name+"/-/"+file, true, nil)
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
}

// distTags serves GET .../dist-tags and PUT/DELETE .../dist-tags/<tag>.
func (h *handler) distTags(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string, rest []string) {
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		if err := h.authorize(r, rp, name, auth.Read); err != nil {
			h.fail(w, err)
			return
		}
		pk, err := h.packumentOf(r, rp, name, 0)
		if err != nil {
			h.fail(w, err)
			return
		}
		httpx.JSON(w, http.StatusOK, pk.DistTags)
	case len(rest) == 1 && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		tag := rest[0]
		if tag == "" || strings.ContainsAny(tag, "/\\ ") {
			h.fail(w, fmt.Errorf("%w: invalid tag", httpx.ErrBadRequest))
			return
		}
		target, err := h.localTarget(r, rp, name, auth.Deploy)
		if err != nil {
			h.fail(w, err)
			return
		}
		var version string
		if r.Method == http.MethodPut {
			if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&version); err != nil || version == "" {
				h.fail(w, fmt.Errorf("%w: send the version as a JSON string", httpx.ErrBadRequest))
				return
			}
		} else if tag == "latest" {
			h.fail(w, fmt.Errorf("%w: the latest tag cannot be removed", httpx.ErrBadRequest))
			return
		}
		var tags map[string]string
		err = h.svc.Lock(r.Context(), func() error {
			pk, err := h.localPackument(r.Context(), target, name)
			if err != nil {
				return err
			}
			if r.Method == http.MethodPut {
				if _, ok := pk.Versions[version]; !ok {
					return fmt.Errorf("%w: version %s of %s", artifact.ErrNotFound, version, name)
				}
				pk.DistTags[tag] = version
			} else {
				delete(pk.DistTags, tag)
			}
			tags = pk.DistTags
			return h.writeDistTags(r.Context(), target, name, tags, h.svc.Auth.Actor(r))
		}, "npm", target.Name, name)
		if err != nil {
			h.fail(w, err)
			return
		}
		h.svc.Audit.Audit(r, "npm.dist-tag", target.Name+"/"+name, true, map[string]any{"tag": tag, "version": version})
		httpx.JSON(w, http.StatusOK, tags)
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// writeDistTags stores a local package's dist-tags.
func (h *handler) writeDistTags(ctx context.Context, rp *repo.Repository, name string, tags map[string]string, actor string) error {
	b, err := json.Marshal(tags)
	if err != nil {
		return err
	}
	u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
	if err != nil {
		return err
	}
	_, err = h.svc.Artifacts.Put(ctx, rp.ID, name+"/"+dirMeta+"/"+fileDistTags, u, artifact.PutOptions{
		ContentType: "application/json", Overwrite: true, UploadedBy: actor,
	})
	return err
}

// checkIntegrity verifies a tarball against the shasum (sha1 hex) and integrity (SRI, sha512 or sha1) the client
// computed. At least one must be given.
func checkIntegrity(data []byte, shasum, integrity string) error {
	checks := blobChecksums(shasum, integrity)
	if len(checks) == 0 {
		return fmt.Errorf("%w: the version has no dist.shasum or dist.integrity", httpx.ErrBadRequest)
	}
	for _, c := range checks {
		h := c.New()
		h.Write(data)
		if !bytes.Equal(h.Sum(nil), c.Sum) {
			return fmt.Errorf("%w: %s does not match", blob.ErrDigestMismatch, c.Name)
		}
	}
	return nil
}

// blobChecksums turns npm's dist.shasum and dist.integrity into checks for blob ingestion. Unknown or malformed
// entries are skipped.
func blobChecksums(shasum, integrity string) []blob.Checksum {
	var out []blob.Checksum
	if b, err := hex.DecodeString(shasum); err == nil && len(b) == sha1.Size {
		out = append(out, blob.Checksum{Name: "shasum", New: sha1.New, Sum: b})
	}
	for _, sri := range strings.Fields(integrity) {
		algo, b64, ok := strings.Cut(sri, "-")
		if !ok {
			continue
		}
		if i := strings.IndexByte(b64, '?'); i >= 0 {
			b64 = b64[:i]
		}
		sum, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		switch {
		case algo == "sha512" && len(sum) == sha512.Size:
			out = append(out, blob.Checksum{Name: "integrity sha512", New: sha512.New, Sum: sum})
		case algo == "sha1" && len(sum) == sha1.Size:
			out = append(out, blob.Checksum{Name: "integrity sha1", New: sha1.New, Sum: sum})
		}
	}
	return out
}

// licensesOf reads package.json's license field: an SPDX id or expression, or the legacy {"type": ...} form.
func licensesOf(v any) []string {
	switch l := v.(type) {
	case string:
		l = strings.Trim(l, "() ")
		if l == "" || strings.ContainsAny(l, " ") {
			// An expression such as "MIT OR Apache-2.0": record the ids it names.
			var ids []string
			for _, f := range strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(l)) {
				if f != "OR" && f != "AND" && f != "WITH" {
					ids = append(ids, f)
				}
			}
			return ids
		}
		return []string{l}
	case map[string]any:
		if t, ok := l["type"].(string); ok && t != "" {
			return []string{t}
		}
	}
	return nil
}
