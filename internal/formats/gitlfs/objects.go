// SPDX-License-Identifier: Apache-2.0

package gitlfs

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// maxBatch caps a batch request's body, and maxObjects its objects.
	maxBatch   = 16 << 20
	maxObjects = 10000
	// transferTTL is how long an upload or download URL the batch API gives is valid.
	transferTTL = time.Hour
)

// object is an object of a batch request or response.
type object struct {
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

// transferToken is what a transfer URL carries: git lfs sends an upload or download to it with the action's
// headers only, so the URL itself grants that transfer of that object, for transferTTL.
type transferToken struct {
	Op      string `json:"p"`
	Repo    int64  `json:"r"`
	OID     string `json:"o"`
	Size    int64  `json:"s"`
	Actor   string `json:"a"`
	Expires int64  `json:"e"`
}

func (h *handler) transferKey() ([]byte, error) {
	key := h.svc.Repos.Box().DeriveKey("gitlfs-transfer")
	if key == nil {
		return nil, errors.New("git lfs transfers need a master key (see docs/configuration.md)")
	}
	return key, nil
}

func (h *handler) sign(t transferToken) (string, error) {
	key, err := h.transferKey()
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(t)
	m := hmac.New(sha256.New, key)
	m.Write(b)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(b) + "." + enc.EncodeToString(m.Sum(nil)), nil
}

// openToken checks a transfer URL's token for op on rp's object oid.
func (h *handler) openToken(s, op string, rp *repo.Repository, oid string) (*transferToken, error) {
	key, err := h.transferKey()
	if err != nil {
		return nil, err
	}
	invalid := fmt.Errorf("%w: invalid transfer URL", auth.ErrUnauthenticated)
	payload, sig, ok := cutDot(s)
	enc := base64.RawURLEncoding
	b, err1 := enc.DecodeString(payload)
	got, err2 := enc.DecodeString(sig)
	if !ok || err1 != nil || err2 != nil {
		return nil, invalid
	}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	var t transferToken
	if !hmac.Equal(got, m.Sum(nil)) || json.Unmarshal(b, &t) != nil || t.Op != op || t.Repo != rp.ID || t.OID != oid {
		return nil, invalid
	}
	if time.Now().Unix() > t.Expires {
		return nil, fmt.Errorf("%w: the transfer URL has expired", auth.ErrUnauthenticated)
	}
	return &t, nil
}

func cutDot(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

func (h *handler) transferURL(r *http.Request, rp *repo.Repository, op string, o object) (map[string]any, error) {
	tok, err := h.sign(transferToken{Op: op, Repo: rp.ID, OID: o.OID, Size: o.Size, Actor: h.svc.Auth.Actor(r),
		Expires: time.Now().Add(transferTTL).Unix()})
	if err != nil {
		return nil, err
	}
	return map[string]any{op: map[string]any{"href": h.endpoint(r, rp) + "/objects/" + o.OID + "?token=" + url.QueryEscape(tok),
		"expires_in": int(transferTTL.Seconds())}}, nil
}

// batch answers the batch API: for an upload, where to send each object the repository does not have; for a
// download, where to get each object it has, and a 404 error for each it does not.
func (h *handler) batch(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	var q struct {
		Operation string   `json:"operation"`
		Transfers []string `json:"transfers"`
		Objects   []object `json:"objects"`
		HashAlgo  string   `json:"hash_algo"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBatch)).Decode(&q); err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	if q.HashAlgo != "" && q.HashAlgo != "sha256" {
		h.fail(w, fmt.Errorf("%w: only sha256 object IDs are supported", httpx.ErrConflict))
		return
	}
	if len(q.Objects) > maxObjects {
		h.fail(w, fmt.Errorf("%w: more than %d objects in a batch", httpx.ErrBadRequest, maxObjects))
		return
	}
	var out []map[string]any
	var err error
	switch q.Operation {
	case "upload":
		out, err = h.batchUpload(r, rp, q.Objects)
	case "download":
		out, err = h.batchDownload(r, rp, q.Objects)
	default:
		err = fmt.Errorf("%w: operation %q", httpx.ErrBadRequest, q.Operation)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transfer": "basic", "objects": out, "hash_algo": "sha256"})
}

func objectError(o object, code int, msg string) map[string]any {
	return map[string]any{"oid": o.OID, "size": o.Size, "error": map[string]any{"code": code, "message": msg}}
}

func (h *handler) batchUpload(r *http.Request, rp *repo.Repository, objs []object) ([]map[string]any, error) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	if err := h.authorizeAll(r, []*repo.Repository{rp, target}, "objects/", auth.Deploy); err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(objs))
	for _, o := range objs {
		switch {
		case !oidRE.MatchString(o.OID) || o.Size < 0:
			out = append(out, objectError(o, http.StatusUnprocessableEntity, "invalid object"))
			continue
		case target.Local.MaxUploadSize > 0 && o.Size > target.Local.MaxUploadSize:
			out = append(out, objectError(o, http.StatusUnprocessableEntity, "the object is larger than the repository accepts"))
			continue
		}
		e := map[string]any{"oid": o.OID, "size": o.Size, "authenticated": true}
		a, err := h.svc.Artifacts.Get(ctx, target.ID, objectPath(o.OID))
		switch {
		case err == nil && a.Size == o.Size:
			// The repository has it: nothing to send.
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return nil, err
		default:
			if e["actions"], err = h.transferURL(r, rp, "upload", o); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, nil
}

func (h *handler) batchDownload(r *http.Request, rp *repo.Repository, objs []object) ([]map[string]any, error) {
	if err := h.svc.Auth.Authorize(r, rp, "objects/", auth.Read); err != nil {
		return nil, err
	}
	var valid []object
	for _, o := range objs {
		if oidRE.MatchString(o.OID) && o.Size >= 0 {
			valid = append(valid, o)
		}
	}
	found, err := h.locate(r, rp, valid, 0)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(objs))
	for _, o := range objs {
		size, ok := found[o.OID]
		switch {
		case !oidRE.MatchString(o.OID) || o.Size < 0:
			out = append(out, objectError(o, http.StatusUnprocessableEntity, "invalid object"))
		case !ok:
			out = append(out, objectError(o, http.StatusNotFound, "object does not exist"))
		default:
			o.Size = size
			actions, err := h.transferURL(r, rp, "download", o)
			if err != nil {
				return nil, err
			}
			out = append(out, map[string]any{"oid": o.OID, "size": o.Size, "authenticated": true, "actions": actions})
		}
	}
	return out, nil
}

// locate finds which objects rp has (stored, cached, or on a remote's upstream), with their sizes. Through a
// virtual repository, members the caller may not read are not asked.
func (h *handler) locate(r *http.Request, rp *repo.Repository, objs []object, depth int) (map[string]int64, error) {
	ctx := r.Context()
	out := map[string]int64{}
	switch rp.Kind {
	case repo.Local, repo.Remote:
		var missing []object
		for _, o := range objs {
			a, err := h.svc.Artifacts.Get(ctx, rp.ID, objectPath(o.OID))
			switch {
			case err == nil:
				out[o.OID] = a.Size
			case errors.Is(err, artifact.ErrNotFound):
				missing = append(missing, o)
			default:
				return nil, err
			}
		}
		if rp.Kind == repo.Remote && len(missing) > 0 && !rp.Remote.Offline {
			actions, err := h.upstreamBatch(ctx, rp, missing)
			if err != nil && !isNotFound(err) {
				return nil, err
			}
			for oid, a := range actions {
				out[oid] = a.size
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return out, nil
		}
		for _, m := range h.allMembers(ctx, rp) {
			var rest []object
			for _, o := range objs {
				if _, ok := out[o.OID]; !ok {
					rest = append(rest, o)
				}
			}
			if len(rest) == 0 {
				break
			}
			if h.svc.Auth.Authorize(r, m, "objects/", auth.Read) != nil {
				continue
			}
			got, err := h.locate(r, m, rest, depth+1)
			if err != nil {
				return nil, err
			}
			for oid, size := range got {
				out[oid] = size
			}
		}
	}
	return out, nil
}

// upload stores an object sent to an upload URL the batch API gave (or, with credentials, to the object's URL),
// checked against its SHA-256 and size.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, oid string) {
	ctx := r.Context()
	size := int64(-1)
	actor := h.svc.Auth.Actor(r)
	if tok := r.URL.Query().Get("token"); tok != "" {
		t, err := h.openToken(tok, "upload", rp, oid)
		if err != nil {
			h.fail(w, err)
			return
		}
		size, actor = t.Size, t.Actor
	} else if actor == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated))
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	if size < 0 {
		if err := h.authorizeAll(r, []*repo.Repository{rp, target}, objectPath(oid), auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	p := objectPath(oid)
	u, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: size, Digest: "sha256:" + oid, MaxSize: target.Local.MaxUploadSize})
	if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	defer u.Discard(ctx)
	if _, err := h.svc.Artifacts.Get(ctx, target.ID, p); err == nil {
		w.WriteHeader(http.StatusOK) // the same object again (it is named by its content)
		return
	}
	a, err := h.svc.Artifacts.Put(ctx, target.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream", UploadedBy: actor})
	if err != nil && !errors.Is(err, artifact.ErrExists) {
		h.fail(w, err)
		return
	}
	if a != nil {
		h.svc.Log.Info("object uploaded", "repo", target.Name, "path", p, "size", a.Size)
		h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size, "actor": actor})
	}
	w.WriteHeader(http.StatusOK)
}

// download serves an object, from a download URL the batch API gave or with credentials.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, oid string) {
	size := int64(-1)
	trusted := false
	if tok := r.URL.Query().Get("token"); tok != "" {
		t, err := h.openToken(tok, "download", rp, oid)
		if err != nil {
			h.fail(w, err)
			return
		}
		size, trusted = t.Size, true
	} else if err := h.svc.Auth.Authorize(r, rp, objectPath(oid), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if s, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64); err == nil && size < 0 {
		size = s
	}
	a, err := h.resolve(r, rp, oid, size, 0, trusted)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/octet-stream"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// resolve finds an object in rp: stored, cached, or (for a remote) fetched. trusted skips the members' permission
// checks, which the batch API made when it gave the download URL.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, oid string, size int64, depth int, trusted bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := objectPath(oid)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		return h.remoteObject(ctx, rp, oid, size)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		var firstErr error
		for _, m := range h.allMembers(ctx, rp) {
			if !trusted && h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, oid, size, depth+1, trusted)
			if err == nil {
				return a, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}
