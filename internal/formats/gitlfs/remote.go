// SPDX-License-Identifier: Apache-2.0

package gitlfs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// upstreamChunk is how many objects one upstream batch request asks about.
const upstreamChunk = 100

// defaultFileHosts are hosts, by suffix, that well-known upstreams send downloads to, for remotes that list no
// remote.fileHosts: Hugging Face's CDN (per region) and GitHub's object storage.
var defaultFileHosts = map[string][]string{
	"huggingface.co": {".hf.co", ".huggingface.co"},
	"github.com":     {"github-cloud.githubusercontent.com", "github-cloud.s3.amazonaws.com", "media.githubusercontent.com"},
}

// action is where an upstream says to download an object.
type action struct {
	href   string
	header map[string]string
	size   int64
}

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: cfg.FileHosts}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

// allowed applies the remote's include and exclude patterns to an object's path (objects/<aa>/<bb>/<oid>).
func allowed(rp *repo.Repository, oid string) bool {
	cfg, p := rp.Remote, objectPath(oid)
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

// hrefAllowed reports whether an upstream's download URL may be fetched: over https (unless the upstream itself is
// plain http, on its own host), from the upstream's host, one of the remote's fileHosts, or a default for it.
func hrefAllowed(rp *repo.Repository, href *url.URL) bool {
	base, err := url.Parse(rp.Remote.URL)
	if err != nil {
		return false
	}
	host := href.Hostname()
	if host == base.Hostname() {
		return href.Scheme == "https" || (href.Scheme == base.Scheme && href.Scheme == "http")
	}
	if href.Scheme != "https" {
		return false
	}
	if slices.Contains(rp.Remote.FileHosts, href.Host) || slices.Contains(rp.Remote.FileHosts, host) {
		return true
	}
	if len(rp.Remote.FileHosts) > 0 {
		return false
	}
	for _, d := range defaultFileHosts[base.Hostname()] {
		if host == d || (strings.HasPrefix(d, ".") && strings.HasSuffix(host, d)) {
			return true
		}
	}
	return false
}

// upstreamBatch asks a remote's upstream for download actions for objs; objects it does not have are left out.
func (h *handler) upstreamBatch(ctx context.Context, rp *repo.Repository, objs []object) (map[string]action, error) {
	out := map[string]action{}
	for len(objs) > 0 {
		n := min(len(objs), upstreamChunk)
		if err := h.upstreamBatchChunk(ctx, rp, objs[:n], out); err != nil {
			return nil, err
		}
		objs = objs[n:]
	}
	return out, nil
}

func (h *handler) upstreamBatchChunk(ctx context.Context, rp *repo.Repository, objs []object, out map[string]action) error {
	up, err := h.upstream(rp)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"operation": "download", "transfers": []string{"basic"}, "objects": objs,
		"hash_algo": "sha256"})
	endpoint := strings.TrimSuffix(rp.Remote.URL, "/") + "/objects/batch"
	timeout := up.Timeout
	if timeout <= 0 {
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// endpoint is the configured upstream's own.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body)) //nolint:gosec // G704: see above.
	if err != nil {
		return err
	}
	req.Header.Set("Accept", mediaType)
	req.Header.Set("Content-Type", mediaType)
	switch {
	case up.Username != "":
		req.SetBasicAuth(up.Username, up.Password)
	case up.Password != "":
		req.Header.Set("Authorization", "Bearer "+up.Password)
	}
	resp, err := h.svc.Fetcher.HTTPClient().Do(req) //nolint:gosec // G704: the configured upstream (above).
	if err != nil {
		return fmt.Errorf("%w: %v", remote.ErrUpstream, err) //nolint:errorlint // reported, not matched
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %s", remote.ErrNotFound, endpoint)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w (HTTP %d)", remote.ErrAuth, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%w: the upstream's batch API answered HTTP %d", remote.ErrUpstream, resp.StatusCode)
	}
	var r struct {
		Transfer string `json:"transfer"`
		Objects  []struct {
			OID     string `json:"oid"`
			Size    int64  `json:"size"`
			Actions struct {
				Download *struct {
					Href   string            `json:"href"`
					Header map[string]string `json:"header"`
				} `json:"download"`
			} `json:"actions"`
			Error *struct {
				Code int `json:"code"`
			} `json:"error"`
		} `json:"objects"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBatch)).Decode(&r); err != nil {
		return fmt.Errorf("%w: the upstream's batch response: %v", remote.ErrUpstream, err) //nolint:errorlint // reported
	}
	if r.Transfer != "" && r.Transfer != "basic" {
		return fmt.Errorf("%w: the upstream chose the %q transfer", remote.ErrUpstream, r.Transfer)
	}
	asked := map[string]bool{}
	for _, o := range objs {
		asked[o.OID] = true
	}
	for _, o := range r.Objects {
		if !asked[o.OID] || o.Error != nil || o.Actions.Download == nil || o.Size < 0 {
			continue
		}
		u, err := url.Parse(o.Actions.Download.Href)
		if err != nil || !hrefAllowed(rp, u) {
			h.svc.Log.Warn("upstream download URL refused (add its host to remote.fileHosts)", "repo", rp.Name,
				"oid", o.OID, "host", hostOf(o.Actions.Download.Href))
			continue
		}
		out[o.OID] = action{href: o.Actions.Download.Href, header: o.Actions.Download.Header, size: o.Size}
	}
	return nil
}

func hostOf(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Host
	}
	return ""
}

// remoteObject returns an object of a remote repository: cached, or fetched once from its upstream and checked
// against its SHA-256 and size (an object never changes).
func (h *handler) remoteObject(ctx context.Context, rp *repo.Repository, oid string, size int64) (*artifact.Artifact, error) {
	p := objectPath(oid)
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil {
		return a, nil
	} else if !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if rp.Remote.Offline || !allowed(rp, oid) {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		actions, err := h.upstreamBatch(ctx, rp, []object{{OID: oid, Size: max(size, 0)}})
		if err != nil {
			return err
		}
		a, ok := actions[oid]
		if !ok {
			return fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		up, err := h.upstream(rp)
		if err != nil {
			return err
		}
		dl := remote.Upstream{Label: up.Label, Timeout: up.Timeout, RateLimitWait: up.RateLimitWait, RedirectHosts: up.RedirectHosts, Header: http.Header{}}
		for k, v := range a.header {
			dl.Header.Set(k, v)
		}
		// The upstream's credentials go to its own host only, and not over an Authorization the action gives.
		if u, err := url.Parse(a.href); err == nil && u.Hostname() == hostOf(rp.Remote.URL) && dl.Header.Get("Authorization") == "" {
			dl.Username, dl.Password = up.Username, up.Password
		}
		// The client's size is part of the object's identity: an upstream that names another is not trusted.
		if size >= 0 && a.size != size {
			return fmt.Errorf("%w: %s: the upstream gives %d bytes, the client %d", remote.ErrUpstream, p, a.size, size)
		}
		// Asked without a size (a direct download), the upstream may answer with the 0 it was sent (Hugging Face
		// does): the object is then checked against its ID alone, and the body capped at the configured maximum.
		exp := blob.Expect{Size: a.size, Digest: "sha256:" + oid}
		if size < 0 && a.size == 0 {
			exp.Size = -1
		}
		limit := h.svc.MaxLFSObjectSize
		if limit > 0 && exp.Size > limit {
			return fmt.Errorf("%w: %s: %d bytes is over the %d-byte limit", remote.ErrUpstream, p, exp.Size, limit)
		}
		// The body stops at the size it should have (or the limit), not after whatever the upstream streams.
		exp.MaxSize = limit
		if exp.Size > 0 {
			exp.MaxSize = exp.Size
		}
		u, _, err := h.svc.Fetcher.Download(ctx, dl, a.href, exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) || errors.Is(err, blob.ErrTooLarge) {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream"}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "size", u.Size)
		return nil
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+p, done, fetch); err != nil {
		return nil, err
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}
