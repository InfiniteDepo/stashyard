// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// defaultTagTTL is how long a cached tag is served before the upstream is asked whether it moved.
const defaultTagTTL = 10 * time.Minute

// upstream describes how to reach a remote repository's registry for one image.
type upstream struct {
	base  string // https://registry-1.docker.io
	image string // the image name upstream, e.g. library/nginx
	conn  remote.Upstream
}

// dockerHubHosts are the names of Docker Hub's registry, where single-component images live under library/.
var dockerHubHosts = map[string]bool{"docker.io": true, "index.docker.io": true, "registry-1.docker.io": true}

// upstreamFor builds the upstream of image in rp, with registry token authentication.
func (h *handler) upstreamFor(ctx context.Context, rp *repo.Repository, image string) (*upstream, error) {
	cfg := rp.Remote
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSuffix(cfg.URL, "/"), "/v2"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: repository %s has an invalid upstream URL", remote.ErrUpstream, rp.Name)
	}
	var upImage string
	u.Host, upImage = registryImage(u.Host, image)
	password := ""
	if sealed := cfg.SealedPassword(); sealed != "" {
		if password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return nil, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	username := cfg.Username
	if username, password, err = h.registryCreds(ctx, rp, u.Host, u.Scheme, username, password); err != nil {
		return nil, err
	}
	auth := &tokenAuth{cache: h.tokens, client: h.svc.Fetcher.HTTPClient(), key: rp.Name + "\x00" + upImage,
		username: username, password: password, plainHTTP: u.Scheme == "http", timeout: cfg.Timeout.Std(),
		host: u.Host, fileHosts: cfg.FileHosts}
	return &upstream{base: u.String(), image: upImage, conn: remote.Upstream{Label: rp.Name,
		Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), Auth: auth, Header: http.Header{"Accept": {manifestAccept}}, RedirectHosts: cfg.FileHosts,
	}}, nil
}

// registryImage maps an upstream host and image to where the image is: Docker Hub's names (docker.io) are served by
// registry-1.docker.io, and its single-component official images live under library/.
func registryImage(host, image string) (string, string) {
	if !dockerHubHosts[host] {
		return host, image
	}
	if !strings.Contains(image, "/") {
		image = "library/" + image
	}
	return "registry-1.docker.io", image
}

func (u *upstream) url(kind, ref string) string {
	return u.base + "/v2/" + u.image + "/" + kind + "/" + ref
}

// allowed applies the repository's include and exclude patterns to the image path.
func allowed(cfg *repo.RemoteConfig, path string) bool {
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, path)) && !pathmatch.Any(cfg.Exclude, path)
}

// remoteManifest returns a cached manifest, fetching or refreshing it from the upstream. Digests never change, so
// they are fetched once; tags are re-checked after the metadata TTL with a HEAD request, and the cached tag is
// served if the upstream is unreachable.
func (h *handler) remoteManifest(ctx context.Context, rp *repo.Repository, image, ref string) (*artifact.Artifact, error) {
	path := manifestPath(image, ref)
	cached, err := h.svc.Artifacts.Get(ctx, rp.ID, path)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	ttl := rp.Remote.MetadataTTL.Std()
	if ttl <= 0 {
		ttl = defaultTagTTL
	}
	isDigest := validDigest(ref)
	fresh := func(a *artifact.Artifact) bool { return a != nil && (isDigest || time.Since(a.UpdatedAt) < ttl) }
	if fresh(cached) || rp.Remote.Offline || !allowed(rp.Remote, path) {
		if cached != nil {
			return cached, nil
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, path)
	}
	up, err := h.upstreamFor(ctx, rp, image)
	if err != nil {
		return nil, err
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, path)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		store := h.svc.Artifacts.With(conn)
		if cached != nil && !isDigest {
			if head, err := h.svc.Fetcher.Head(ctx, up.conn, up.url("manifests", ref)); err == nil && head.Digest == cached.Digest {
				// Unchanged upstream: refresh the tag's time so it is not checked again until the TTL passes.
				return h.relink(ctx, store, rp.ID, cached)
			}
		}
		body, resp, err := h.svc.Fetcher.Fetch(ctx, up.conn, up.url("manifests", ref), maxManifestSize)
		if err != nil {
			return err
		}
		digest := digestOf(body)
		if (isDigest && digest != ref) || (resp.Digest != "" && resp.Digest != digest) {
			return fmt.Errorf("%w: upstream manifest digest %s does not match %s", blob.ErrDigestMismatch, digest, ref)
		}
		_, meta, err := parseManifest(body, resp.ContentType)
		if err != nil {
			return fmt.Errorf("%w: upstream sent an unreadable manifest: %w", remote.ErrUpstream, err)
		}
		metaJSON, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(body), blob.Expect{Digest: digest, Size: int64(len(body))})
		if err != nil {
			return err
		}
		if _, err := store.Put(ctx, rp.ID, image+"/"+dirManifests+"/"+digest, u, artifact.PutOptions{
			ContentType: meta.MediaType, Overwrite: true, Metadata: metaJSON,
		}); err != nil {
			return err
		}
		if !isDigest {
			tm, err := json.Marshal(tagMeta{Digest: digest, MediaType: meta.MediaType})
			if err != nil {
				return err
			}
			if _, err := store.Link(ctx, rp.ID, path, digest, artifact.PutOptions{
				ContentType: meta.MediaType, Overwrite: true, Metadata: tm,
			}); err != nil {
				return err
			}
		}
		h.svc.Log.Info("cached manifest from upstream", "repo", rp.Name, "image", image, "ref", ref, "digest", digest)
		return nil
	}
	err = h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+path, done, fetch)
	if err != nil {
		if cached != nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached tag", "repo", rp.Name, "path", path, "err", err)
			return cached, nil
		}
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, path)
}

// relink rewrites a cached tag unchanged, which bumps its update time.
func (h *handler) relink(ctx context.Context, store *artifact.Store, repoID int64, a *artifact.Artifact) error {
	_, err := store.Link(ctx, repoID, a.Path, a.Digest, artifact.PutOptions{
		ContentType: a.ContentType, Overwrite: true, Metadata: a.Metadata,
	})
	return err
}

// remoteBlob returns a cached layer, fetching it from the upstream once across the cluster.
func (h *handler) remoteBlob(ctx context.Context, rp *repo.Repository, image, digest string) (*artifact.Artifact, error) {
	path := image + "/" + dirBlobs + "/" + digest
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, path)
	if err == nil || !errors.Is(err, artifact.ErrNotFound) || rp.Remote.Offline || !allowed(rp.Remote, path) {
		return a, err
	}
	up, err := h.upstreamFor(ctx, rp, image)
	if err != nil {
		return nil, err
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, path)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		conn2 := up.conn
		conn2.Header = nil // blobs are octet streams; the manifest Accept header is not wanted
		u, _, err := h.svc.Fetcher.Download(ctx, conn2, up.url("blobs", digest), blob.Expect{Digest: digest, Size: -1})
		if err != nil {
			return err
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, path, u, artifact.PutOptions{Overwrite: true})
		if err == nil {
			h.svc.Log.Info("cached blob from upstream", "repo", rp.Name, "image", image, "digest", digest, "size", u.Size)
		}
		return err
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+path, done, fetch); err != nil {
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, path)
}

// remoteTags asks the upstream for an image's tags, without those the remote's include and exclude patterns rule
// out. The upstream is not asked about an image whose tag folder (<image>/_tags) they rule out.
func (h *handler) remoteTags(ctx context.Context, rp *repo.Repository, image string) ([]string, error) {
	if rp.Remote.Offline || !allowed(rp.Remote, image+"/"+dirTags) {
		return nil, nil
	}
	up, err := h.upstreamFor(ctx, rp, image)
	if err != nil {
		return nil, err
	}
	var names []string
	next := up.base + "/v2/" + up.image + "/tags/list?n=1000"
	for range 20 { // bounded: 20 pages of 1000
		conn := up.conn
		conn.Header = http.Header{"Accept": {"application/json"}}
		body, resp, err := h.svc.Fetcher.Fetch(ctx, conn, next, 8<<20)
		if err != nil {
			return names, err
		}
		var page struct {
			Tags []string `json:"tags"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return names, fmt.Errorf("%w: unreadable tag list: %w", remote.ErrUpstream, err)
		}
		for _, n := range page.Tags {
			if allowed(rp.Remote, manifestPath(image, n)) {
				names = append(names, n)
			}
		}
		link := linkNext(resp.Link)
		if link == "" {
			break
		}
		base, _ := url.Parse(up.base)
		u, err := base.Parse(link)
		if err != nil || u.Scheme != base.Scheme || u.Host != base.Host {
			break // only follow pages on the upstream itself, where the credentials are meant to go
		}
		next = u.String()
	}
	return names, nil
}

// linkNext extracts the target of a rel="next" Link header.
func linkNext(h string) string {
	for part := range strings.SplitSeq(h, ",") {
		if strings.Contains(part, `rel="next"`) {
			start, end := strings.Index(part, "<"), strings.Index(part, ">")
			if start >= 0 && end > start {
				return part[start+1 : end]
			}
		}
	}
	return ""
}

// tokenCache holds registry bearer tokens per repository and upstream image.
type tokenCache struct {
	mu     sync.Mutex
	tokens map[string]cachedToken
}

type cachedToken struct {
	token   string
	expires time.Time
}

func newTokenCache() *tokenCache { return &tokenCache{tokens: map[string]cachedToken{}} }

func (c *tokenCache) get(key string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.tokens[key]
	if !ok || time.Now().After(t.expires) {
		delete(c.tokens, key)
		return ""
	}
	return t.token
}

func (c *tokenCache) put(key, token string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tokens) > 10000 { // bounded; tokens are cheap to get again
		c.tokens = map[string]cachedToken{}
	}
	c.tokens[key] = cachedToken{token: token, expires: time.Now().Add(ttl)}
}

// tokenAuth implements the registry token flow: the upstream answers 401 with a Bearer challenge naming a token
// service, which is asked for a token (with the repository's credentials, if any), and the request is retried.
type tokenAuth struct {
	cache              *tokenCache
	client             *http.Client
	key                string
	username, password string
	// plainHTTP allows an http token service with credentials, for an upstream reached over http anyway.
	plainHTTP bool
	timeout   time.Duration
	// host is the upstream's, and fileHosts the other hosts the remote trusts: token realms there get the
	// credentials (as do the known token services of public registries).
	host      string
	fileHosts []string
}

// tokenHosts are the token services of public registries, by registry host.
var tokenHosts = map[string]string{"registry-1.docker.io": "auth.docker.io", "registry.gitlab.com": "gitlab.com"}

var (
	// realmRE, serviceRE and scopeRE accept a challenge's token realm, service and scope; anything else is refused
	// before it reaches a request.
	realmRE   = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?$`)
	serviceRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{0,253}$`)
	scopeRE   = regexp.MustCompile(`^[A-Za-z0-9._:/,*@ -]*$`)
)

func (a *tokenAuth) Authorize(req *http.Request) {
	if t := a.cache.get(a.key); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	} else if a.username != "" {
		req.SetBasicAuth(a.username, a.password)
	}
}

func (a *tokenAuth) Challenge(ctx context.Context, header string) (bool, error) {
	scheme, params := parseChallenge(header)
	raw, service, scope := params["realm"], params["service"], params["scope"]
	if !strings.EqualFold(scheme, "bearer") || raw == "" {
		return false, nil // basic: the credentials were already sent
	}
	if !realmRE.MatchString(raw) || !serviceRE.MatchString(service) || !scopeRE.MatchString(scope) || len(raw)+len(scope) > 4096 {
		return false, fmt.Errorf("%w: invalid token challenge", remote.ErrUpstream)
	}
	realm, err := url.Parse(raw)
	if err != nil {
		return false, fmt.Errorf("%w: invalid token realm", remote.ErrUpstream)
	}
	// The remote's credentials go only to a realm on a host it trusts; a realm elsewhere gets an anonymous token
	// request, and only if it is a public address.
	trusted := realm.Host == a.host || slices.Contains(a.fileHosts, realm.Host) || tokenHosts[a.host] == realm.Host
	if !trusted {
		if err := remote.CheckPublicHost(ctx, realm.Hostname()); err != nil {
			return false, err
		}
	}
	creds := trusted && a.username != ""
	if creds && realm.Scheme == "http" && !a.plainHTTP {
		return false, fmt.Errorf("%w: refusing to send credentials to the http token realm %s", remote.ErrAuth, realm.Host)
	}
	timeout := a.timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	q := realm.Query()
	if service != "" {
		q.Set("service", service)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return false, err
	}
	if creds {
		req.SetBasicAuth(a.username, a.password)
	}
	client := a.client
	if !trusted {
		// An untrusted realm must not redirect to the server's own network either.
		c := *a.client
		next := a.client.CheckRedirect
		c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
			if err := remote.CheckPublicHost(r.Context(), r.URL.Hostname()); err != nil {
				return err
			}
			if next != nil {
				return next(r, via)
			}
			return nil
		}
		client = &c
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("token service %s returned HTTP %d", realm.Host, resp.StatusCode)
	}
	var tr struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&tr); err != nil {
		return false, fmt.Errorf("token service %s: %w", realm.Host, err)
	}
	token := tr.Token
	if token == "" {
		token = tr.AccessToken
	}
	if token == "" {
		return false, fmt.Errorf("token service %s returned no token", realm.Host)
	}
	ttl := time.Duration(tr.ExpiresIn) * time.Second
	if ttl < time.Minute {
		ttl = time.Minute // the spec's minimum lifetime is 60 seconds
	}
	a.cache.put(a.key, token, ttl-10*time.Second)
	return true, nil
}

// parseChallenge parses `Bearer realm="...",service="...",scope="..."`.
func parseChallenge(h string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params := map[string]string{}
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(v, `"`) {
			end := strings.Index(v[1:], `"`)
			if end < 0 {
				params[k] = v[1:]
				break
			}
			params[k], rest = v[1:end+1], v[end+2:]
		} else {
			val, after, _ := strings.Cut(v, ",")
			params[k], rest = strings.TrimSpace(val), after
		}
	}
	return scheme, params
}
