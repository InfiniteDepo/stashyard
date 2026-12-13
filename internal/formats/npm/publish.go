// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- npm's legacy shasum, checked alongside sha512 and sha256
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// defaultMaxTarball bounds a published tarball when the repository sets no upload limit.
const defaultMaxTarball = 128 << 20

// maxAttachments bounds the tarballs one publish request may carry.
const maxAttachments = 16

// publishBody is what npm publish, deprecate and unpublish send, without the tarballs.
type publishBody struct {
	Name     string                     `json:"name"`
	Rev      string                     `json:"_rev"`
	DistTags map[string]string          `json:"dist-tags"`
	Versions map[string]json.RawMessage `json:"versions"`
}

// attachment is a tarball of a publish request, ingested while the request was read.
type attachment struct {
	upload       *blob.Upload
	length       int64 // as the request states it, if it does
	sha1, sha512 []byte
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
// dist-tags, removed versions). rev is the revision in the URL, if any.
func (h *handler) put(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, rev string) {
	target, err := h.localTarget(r, rp, name, auth.Deploy)
	if err != nil {
		h.fail(w, err)
		return
	}
	maxTarball := int64(defaultMaxTarball)
	if target.Local.MaxUploadSize > 0 {
		maxTarball = target.Local.MaxUploadSize
	}
	// Tarballs travel base64-encoded inside the JSON document.
	body, atts, err := h.parsePublish(r.Context(), http.MaxBytesReader(w, r.Body, maxTarball*4/3+1<<20), maxTarball)
	defer func() {
		for _, a := range atts {
			a.upload.Discard(r.Context()) // a no-op for those committed
		}
	}()
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			err = fmt.Errorf("%w: the publish request is larger than %d bytes", blob.ErrTooLarge, tooLarge.Limit)
		}
		h.fail(w, err)
		return
	}
	if body.Name != name {
		h.fail(w, fmt.Errorf("%w: the document names %q, the URL %q", httpx.ErrBadRequest, body.Name, name))
		return
	}
	for t := range body.DistTags {
		if !validTag(t) {
			h.fail(w, fmt.Errorf("%w: invalid dist-tag %q (tags must not look like versions or ranges)", httpx.ErrBadRequest, t))
			return
		}
	}
	if rev == "" {
		rev = body.Rev
	}
	err = h.svc.Lock(r.Context(), func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		if len(atts) > 0 {
			return h.publish(r, target, name, body, atts)
		}
		return h.update(r, rp, target, name, body, rev)
	}, "npm", target.Name, name)
	if err != nil {
		h.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"ok": true, "id": name})
}

// parsePublish reads a publish document as a stream, ingesting each attachment's tarball as soon as it is read,
// so the request is never held whole in memory. The tarballs' hashes are recorded for checking against the
// version documents, which may come before or after them.
func (h *handler) parsePublish(ctx context.Context, r io.Reader, maxTarball int64) (*publishBody, map[string]*attachment, error) {
	body := &publishBody{}
	atts := map[string]*attachment{}
	dec := json.NewDecoder(r)
	bad := func(what string) error {
		return fmt.Errorf("%w: invalid publish document: %s", httpx.ErrBadRequest, what)
	}
	delim := func(want json.Delim) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); !ok || d != want {
			return bad(fmt.Sprintf("expected %q", want))
		}
		return nil
	}
	key := func() (string, error) {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		k, ok := tok.(string)
		if !ok {
			return "", bad("expected a key")
		}
		return k, nil
	}
	skip := func() error { var v json.RawMessage; return dec.Decode(&v) }
	attachmentOf := func() (*attachment, error) {
		a := &attachment{}
		if err := delim('{'); err != nil {
			return nil, err
		}
		for dec.More() {
			k, err := key()
			if err != nil {
				return a, err
			}
			switch k {
			case "length":
				if err := dec.Decode(&a.length); err != nil {
					return a, bad("length")
				}
			case "data":
				if a.upload != nil {
					return a, bad("two data fields")
				}
				tok, err := dec.Token()
				if err != nil {
					return a, err
				}
				data, ok := tok.(string)
				if !ok {
					return a, bad("data must be a string")
				}
				s1, s512 := sha1.New(), sha512.New() // #nosec G401 -- npm's shasum
				src := io.TeeReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(data)), io.MultiWriter(s1, s512))
				u, err := h.svc.Blobs.Ingest(ctx, src, blob.Expect{Size: -1, MaxSize: maxTarball})
				if err != nil {
					var corrupt base64.CorruptInputError
					if errors.As(err, &corrupt) {
						return a, bad("data is not base64")
					}
					return a, err
				}
				a.upload, a.sha1, a.sha512 = u, s1.Sum(nil), s512.Sum(nil)
			default:
				if err := skip(); err != nil {
					return a, err
				}
			}
		}
		if a.upload == nil {
			return a, bad("an attachment has no data")
		}
		return a, delim('}')
	}

	err := func() error {
		if err := delim('{'); err != nil {
			return err
		}
		for dec.More() {
			k, err := key()
			if err != nil {
				return err
			}
			switch k {
			case "name":
				err = dec.Decode(&body.Name)
			case "_rev":
				err = dec.Decode(&body.Rev)
			case "dist-tags":
				err = dec.Decode(&body.DistTags)
			case "versions":
				err = dec.Decode(&body.Versions)
			case "_attachments":
				if err := delim('{'); err != nil {
					return err
				}
				for dec.More() {
					file, err := key()
					if err != nil {
						return err
					}
					if _, dup := atts[file]; dup || len(atts) >= maxAttachments {
						return bad("too many or duplicate attachments")
					}
					a, err := attachmentOf()
					if a != nil && a.upload != nil {
						atts[file] = a
					}
					if err != nil {
						return err
					}
				}
				err = delim('}')
			default:
				err = skip()
			}
			if err != nil {
				return err
			}
		}
		return delim('}')
	}()
	if err != nil {
		var syntax *json.SyntaxError
		var typ *json.UnmarshalTypeError
		if errors.As(err, &syntax) || errors.As(err, &typ) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = bad(err.Error())
		}
		return body, atts, err
	}
	return body, atts, nil
}

func republished(name, version string) error {
	return fmt.Errorf("%w: %s@%s is already published; publish a new version", httpx.ErrConflict, name, version)
}

// publish stores the versions a publish request carries, with their tarballs, and applies its dist-tags.
func (h *handler) publish(r *http.Request, rp *repo.Repository, name string, body *publishBody, atts map[string]*attachment) error {
	ctx := r.Context()
	if len(body.Versions) == 0 {
		return fmt.Errorf("%w: no versions to publish", httpx.ErrBadRequest)
	}
	type staged struct {
		version string
		doc     json.RawMessage
		att     *attachment
		meta    versionDoc
	}
	var todo []staged
	for v, doc := range body.Versions {
		var vd versionDoc
		if err := json.Unmarshal(doc, &vd); err != nil || vd.Version != v || vd.Name != name {
			return fmt.Errorf("%w: version %s must name %s@%s", httpx.ErrBadRequest, v, name, v)
		}
		if strings.ContainsAny(v, "/\\") || v == "" || len(v) > 256 || validTag(v) {
			return fmt.Errorf("%w: invalid version %q", httpx.ErrBadRequest, v)
		}
		att, ok := atts[baseName(name)+"-"+v+".tgz"]
		if !ok {
			att, ok = atts[name+"-"+v+".tgz"]
		}
		if !ok {
			return fmt.Errorf("%w: no tarball attached for %s", httpx.ErrBadRequest, v)
		}
		if att.length > 0 && att.upload.Size != att.length {
			return fmt.Errorf("%w: tarball of %s has %d bytes, the request says %d", blob.ErrSizeMismatch, v, att.upload.Size, att.length)
		}
		if err := checkIntegrity(att, vd.Dist.Shasum, vd.Dist.Integrity); err != nil {
			return fmt.Errorf("tarball of %s: %w", v, err)
		}
		if !rp.Local.CanOverwrite(tarballPath(name, v)) {
			// The same tarball again is a retried publish, not a republish: it is stored unchanged below.
			if cur, err := h.svc.Artifacts.Get(ctx, rp.ID, tarballPath(name, v)); err == nil && cur.Digest != att.upload.Digest {
				return republished(name, v)
			}
		}
		todo = append(todo, staged{v, doc, att, vd})
	}
	actor := h.svc.Auth.Actor(r)
	now := time.Now().UTC()
	for _, s := range todo {
		doc, err := withTarball(s.doc, "")
		if err != nil {
			return err
		}
		published := &now
		if cur, err := h.svc.Artifacts.Get(ctx, rp.ID, tarballPath(name, s.version)); err == nil && cur.Digest == s.att.upload.Digest &&
			cur.PublishedAt != nil {
			// The same tarball again (a client retrying a publish whose commit it never saw acknowledged): it keeps
			// its publish time, so that the same file is stored again unchanged and nothing is recorded twice.
			published = cur.PublishedAt
		}
		if _, err := h.svc.Artifacts.Put(ctx, rp.ID, tarballPath(name, s.version), s.att.upload, artifact.PutOptions{
			ContentType: "application/octet-stream", Overwrite: rp.Local.CanOverwrite(tarballPath(name, s.version)), Metadata: doc,
			Package:    &artifact.Package{PURL: purlOf(name, s.version), Licenses: licensesOf(s.meta.License), PublishedAt: published},
			UploadedBy: actor,
		}); errors.Is(err, artifact.ErrExists) {
			// Stored meanwhile, or the same tarball with another version document where overwrites are not allowed:
			// the same tarball is kept as it is, other content is a republish.
			if cur, gerr := h.svc.Artifacts.Get(ctx, rp.ID, tarballPath(name, s.version)); gerr != nil || cur.Digest != s.att.upload.Digest {
				return republished(name, s.version)
			}
			continue
		} else if err != nil {
			return err
		}
		h.svc.Log.Info("npm package published", "repo", rp.Name, "package", name, "version", s.version)
		h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+tarballPath(name, s.version), true,
			map[string]any{"package": name, "version": s.version, "digest": s.att.upload.Digest})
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

// update applies a packument PUT without tarballs: deprecation messages and dist-tags, and versions left out of
// the document are unpublished (which needs the delete permission). The document must be based on the current
// revision of the package, as the client read it (rev); otherwise it could unpublish a version published since.
// Through a virtual repository, whose document merges several repositories, versions are never unpublished this
// way (npm then deletes the tarball explicitly); without a revision neither.
func (h *handler) update(r *http.Request, via, rp *repo.Repository, name string, body *publishBody, rev string) error {
	ctx := r.Context()
	pk, err := h.localPackument(ctx, rp, name)
	if err != nil {
		return err
	}
	if rev != "" {
		seen := pk
		if via.ID != rp.ID {
			if seen, err = h.packumentOf(r, via, name, 0); err != nil {
				return err
			}
		}
		if rev != seen.rev() {
			return fmt.Errorf("%w: %s changed since it was read; read it again and retry", httpx.ErrConflict, name)
		}
	}
	unpublish := rev != "" && via.ID == rp.ID
	actor := h.svc.Auth.Actor(r)
	for v, stored := range pk.Versions {
		doc, ok := body.Versions[v]
		if !ok {
			if !unpublish {
				continue
			}
			if err := h.authorize(r, rp, name, auth.Delete); err != nil {
				return err
			}
			if err := h.deleteVersion(r, rp, name, v); err != nil {
				return err
			}
			delete(pk.Versions, v)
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
		// Metadata only: the upload time, which age-based cleanup goes by, stays.
		if _, err := h.svc.Artifacts.SetMetadata(ctx, rp.ID, a.Path, a.Digest, newDoc); err != nil {
			return err
		}
		h.svc.Audit.Audit(r, "artifact.update", rp.Name+"/"+a.Path, true, map[string]any{"deprecated": string(newDoc) != string(stored)})
	}
	if body.DistTags == nil {
		return nil
	}
	tags := pk.DistTags
	if unpublish {
		for t := range tags {
			if _, ok := body.DistTags[t]; !ok && t != "latest" {
				delete(tags, t)
			}
		}
	}
	for t, v := range body.DistTags {
		if _, ok := pk.Versions[v]; ok {
			tags[t] = v
		}
	}
	return h.writeDistTags(ctx, rp, name, tags, actor)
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
	err = h.svc.Lock(r.Context(), func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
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
		if !validTag(tag) {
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
		err = h.svc.Lock(r.Context(), func(ctx context.Context) error {
			r := r.WithContext(ctx) // requests made under the lock carry its fence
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

// validTag reports whether tag can name a dist-tag. Like npm, it refuses anything a client could read as a
// version or a range (1.0.0, v1, ^1, 1.x, *), which would shadow versions.
func validTag(tag string) bool {
	if tag == "" || len(tag) > 128 || strings.ContainsAny(tag, "/\\ <>=^~|*") {
		return false
	}
	c := tag[0]
	if c >= '0' && c <= '9' || (c == 'v' || c == 'V' || c == '=') && len(tag) > 1 && tag[1] >= '0' && tag[1] <= '9' {
		return false
	}
	return tag != "x" && tag != "X"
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

// checkIntegrity verifies an ingested tarball against the shasum (sha1 hex) and integrity (SRI, sha512 or sha1)
// the client computed. At least one must be given.
func checkIntegrity(a *attachment, shasum, integrity string) error {
	checks := blobChecksums(shasum, integrity)
	if len(checks) == 0 {
		return fmt.Errorf("%w: the version has no dist.shasum or dist.integrity", httpx.ErrBadRequest)
	}
	for _, c := range checks {
		got := a.sha1
		if strings.Contains(c.Name, "sha512") {
			got = a.sha512
		}
		if !bytes.Equal(got, c.Sum) {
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
		case algo == "sha256" && len(sum) == sha256.Size:
			out = append(out, blob.Checksum{Name: "integrity sha256", New: sha256.New, Sum: sum})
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
