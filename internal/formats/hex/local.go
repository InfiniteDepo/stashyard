// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"context"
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
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// maxRetireBody caps a retire request's body.
const maxRetireBody = 16 << 10

// publisher checks that the caller is logged in and may act on resource p in rp and its deploy target, which it
// returns.
func (h *handler) publisher(r *http.Request, rp *repo.Repository, p string, action auth.Action) (*repo.Repository, error) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in to publish (HEX_API_KEY)", auth.ErrUnauthenticated) // before reading the body
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	for _, res := range []string{"", p} {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, res, action); err != nil {
				return nil, err
			}
		}
	}
	return target, nil
}

func (h *handler) apiURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name + "/api"
}

// releaseBody is a release as the Hex API describes it.
func (h *handler) releaseBody(r *http.Request, rp *repo.Repository, name string, rel Release) map[string]any {
	api := h.apiURL(r, rp)
	var retired any
	if rel.Retired != nil {
		reason := "other"
		for k, v := range retireReasons {
			if v == rel.Retired.Reason {
				reason = k
			}
		}
		retired = map[string]any{"reason": reason, "message": rel.Retired.Message}
	}
	deps := map[string]any{}
	for _, d := range rel.Dependencies {
		app := d.App
		if app == "" {
			app = d.Package
		}
		deps[d.Package] = map[string]any{"requirement": d.Requirement, "optional": d.Optional, "app": app}
	}
	stamp := time.Unix(rel.Published, 0).UTC().Format(time.RFC3339)
	return map[string]any{
		"version": rel.Version, "checksum": hex.EncodeToString(rel.OuterChecksum), "has_docs": false,
		"url":          api + "/packages/" + name + "/releases/" + rel.Version,
		"package_url":  api + "/packages/" + name,
		"html_url":     h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name + "/packages/" + name,
		"retirement":   retired,
		"requirements": deps, "inserted_at": stamp, "updated_at": stamp,
	}
}

// publish stores a package tarball (the request body) from mix hex.publish or rebar3 hex publish, at
// <name>/<name>-<version>.tar by what its metadata.config gives. A release is immutable unless replace=true and
// local.allowOverwrite: the same tarball again succeeds (a retried publish), another is refused with 409.
func (h *handler) publish(w http.ResponseWriter, r *http.Request, rp *repo.Repository, urlName string) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, "", auth.Deploy)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	defer upl.Discard(ctx)
	info, err := h.tarballInfo(ctx, upl)
	if err == nil && urlName != "" && urlName != info.Name {
		err = fmt.Errorf("the request names package %s, but the tarball is %s", urlName, info.Name)
	}
	if err != nil {
		h.fail(w, r, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	p := tarballPath(info.Name, info.Version)
	if _, err := h.publisher(r, rp, p, auth.Deploy); err != nil {
		h.fail(w, r, err)
		return
	}
	replace := r.URL.Query().Get("replace") == "true"
	m, _ := json.Marshal(meta{Inner: hex.EncodeToString(info.Inner), Dependencies: info.Deps,
		Description: info.Description, Licenses: info.Licenses, Links: info.Links})
	var a *artifact.Artifact
	created := true
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a, created = old, false // the same tarball again: a retried publish
			return nil
		case err == nil && (!replace || !target.Local.CanOverwrite(p)):
			return fmt.Errorf("%w: %s %s is already published with other content (replacing it needs --replace "+
				"and a repository that allows overwrites)", artifact.ErrExists, info.Name, info.Version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/octet-stream",
			Overwrite: replace && target.Local.CanOverwrite(p), Metadata: m,
			Package: &artifact.Package{PURL: purl(info.Name, info.Version)}, UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "publish", target.Name, p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("package published", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	reply(w, r, status, h.releaseBody(r, rp, info.Name, localRelease(a, info.Version)))
}

// revert deletes a release (mix hex.publish --revert).
func (h *handler) revert(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	p := tarballPath(name, version)
	target, err := h.publisher(r, rp, p, auth.Delete)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if err := h.svc.Artifacts.Delete(r.Context(), target.ID, p); err != nil {
		h.fail(w, r, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// retire marks a release retired (POST, with a reason and message) or not (DELETE), as mix hex.retire does.
// Retired releases stay installable; clients warn about them.
func (h *handler) retire(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	ctx := r.Context()
	p := tarballPath(name, version)
	// Retiring changes a published release, as Cargo's yank and npm's deprecate do: it needs delete.
	target, err := h.publisher(r, rp, p, auth.Delete)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var ret *Retirement
	if r.Method == http.MethodPost {
		if ret, err = readRetirement(r); err != nil {
			h.fail(w, r, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
			return
		}
	}
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		a, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		if err != nil {
			return err
		}
		var m meta
		_ = json.Unmarshal(a.Metadata, &m)
		m.Retired = ret
		b, _ := json.Marshal(m)
		_, err = h.svc.Artifacts.SetMetadata(ctx, target.ID, p, a.Digest, b)
		return err
	}, Name, "publish", target.Name, p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.svc.Audit.Audit(r, "artifact.update", target.Name+"/"+p, true, map[string]any{"retired": ret != nil})
	w.WriteHeader(http.StatusNoContent)
}

// readRetirement reads a retire request's reason and message, sent as Erlang terms or JSON.
func readRetirement(r *http.Request) (*Retirement, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxRetireBody+1))
	if err != nil || len(b) > maxRetireBody {
		return nil, errors.New("the body is unreadable or too large")
	}
	var body map[string]any
	if strings.Contains(r.Header.Get("Content-Type"), etfContentType) {
		v, err := decodeETF(b)
		if err != nil {
			return nil, err
		}
		body, _ = v.(map[string]any)
	} else if err := json.Unmarshal(b, &body); err != nil {
		return nil, errors.New("the body is neither Erlang terms nor JSON")
	}
	reason, _ := body["reason"].(string)
	if a, ok := body["reason"].(atom); ok {
		reason = string(a)
	}
	message, _ := body["message"].(string)
	code, ok := retireReasons[strings.ToLower(reason)]
	if !ok {
		return nil, fmt.Errorf("the reason must be one of other, invalid, security, deprecated or renamed, not %q", reason)
	}
	if len(message) > 140 {
		return nil, errors.New("the message is longer than 140 characters")
	}
	return &Retirement{Reason: code, Message: message}, nil
}

// packageInfo describes a package and its releases the caller may read, as mix hex.info shows them.
func (h *handler) packageInfo(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	rs, err := h.releases(r, rp, name, 0, nil, false)
	if err == nil && len(rs) == 0 {
		err = fmt.Errorf("%w: package %s", artifact.ErrNotFound, name)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	sortReleases(rs)
	api := h.apiURL(r, rp)
	var list []any
	retirements := map[string]any{}
	latest, stable := rs[len(rs)-1].Version, ""
	for i := len(rs) - 1; i >= 0; i-- {
		rel := rs[i]
		body := h.releaseBody(r, rp, name, rel)
		list = append(list, map[string]any{"version": rel.Version, "url": body["url"], "has_docs": false,
			"inserted_at": body["inserted_at"]})
		if rel.Retired != nil {
			retirements[rel.Version] = body["retirement"]
		}
		if stable == "" && !vuln.SemVerPrerelease(rel.Version) {
			stable = rel.Version
		}
	}
	// The package's description, licenses and links are those of its newest release in a local repository: a
	// remote's would need its tarball downloaded just for them, so a remote's package has none.
	var m meta
	if a, err := h.resolve(r, rp, name, latest, 0, true); err == nil {
		_ = json.Unmarshal(a.Metadata, &m)
	}
	licenses, links := []any{}, map[string]any{}
	for _, l := range m.Licenses {
		licenses = append(licenses, l)
	}
	for k, v := range m.Links {
		links[k] = v
	}
	var stableV any
	if stable != "" {
		stableV = stable
	}
	cfgVersion := latest
	if stable != "" {
		cfgVersion = stable
	}
	major, rest, _ := strings.Cut(cfgVersion, ".")
	minor, _, _ := strings.Cut(rest, ".")
	repoOpt := ""
	if rp.Kind != repo.Remote {
		repoOpt = ", repo: \"" + signedName(rp) + "\""
	}
	configs := map[string]any{
		"mix.exs":      "{:" + name + ", \"~> " + major + "." + strings.SplitN(minor, "-", 2)[0] + "\"" + repoOpt + "}",
		"rebar.config": "{" + name + ", \"" + cfgVersion + "\"}",
		"erlang.mk":    "dep_" + name + " = hex " + cfgVersion,
	}
	first := time.Unix(rs[0].Published, 0).UTC().Format(time.RFC3339)
	last := time.Unix(rs[len(rs)-1].Published, 0).UTC().Format(time.RFC3339)
	reply(w, r, http.StatusOK, map[string]any{"name": name, "repository": signedName(rp), "releases": list,
		"url": api + "/packages/" + name, "html_url": h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name + "/packages/" + name,
		"docs_html_url": nil, "latest_version": latest, "latest_stable_version": stableV, "retirements": retirements,
		"owners": []any{}, "downloads": map[string]any{}, "configs": configs, "security_advisories": []any{}, "inserted_at": first, "updated_at": last,
		"meta": map[string]any{"description": m.Description, "licenses": licenses, "links": links, "maintainers": []any{}}})
}

// releaseInfo describes one release.
func (h *handler) releaseInfo(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	if err := h.svc.Auth.Authorize(r, rp, tarballPath(name, version), auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	rs, err := h.releases(r, rp, name, 0, nil, false)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	for _, rel := range rs {
		if rel.Version == version {
			reply(w, r, http.StatusOK, h.releaseBody(r, rp, name, rel))
			return
		}
	}
	h.fail(w, r, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, name, version))
}
