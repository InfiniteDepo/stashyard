// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

// DefaultTrivyDBRepository is the Trivy DB's home: an OCI artifact on GitHub's container registry, rebuilt by Aqua
// Security every six hours. Each install downloads it from there or from a mirror; Stashyard never ships a copy.
const DefaultTrivyDBRepository = "ghcr.io/aquasecurity/trivy-db:2"

// Media types of the Trivy DB's OCI artifact. Manifests of this artifact type, or with this config type, are not
// content-scanned (a Stashyard repository may mirror the DB for the gate that needs it).
const (
	TrivyDBArtifactType = "application/vnd.aquasec.trivy.config.v1+json"
	TrivyDBLayerType    = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
)

// TrivyDBOptions configures the Trivy DB feed (vulnerabilities.trivyDB).
type TrivyDBOptions struct {
	// Enabled imports the Trivy DB at every advisory refresh.
	Enabled bool
	// Repository is the DB's OCI reference, <registry>/<repository>:<tag> or @sha256:<digest>: Aqua Security's
	// (DefaultTrivyDBRepository) or a mirror, such as a Stashyard docker remote. Empty, with no URL, means the DB
	// comes only from uploads (ImportUpload).
	Repository string
	// Username and Password authenticate to the registry, if it needs them.
	Username, Password string
	// PlainHTTP reaches the registry over http (a mirror inside the network).
	PlainHTTP bool
	// URL, if set, reads the DB from a file instead of a registry: file:///path to a db.tar.gz, to a trivy.db with
	// its metadata.json beside it, or to a directory holding both (Trivy's cache, <cacheDir>/db).
	URL string
	// Distributions are the families imported (TrivyDistributions); empty means DefaultTrivyDistributions.
	Distributions []string
	// MaxSize caps the download and the extracted DB file each; default 8 GiB.
	MaxSize int64
	// TempDir holds the download and the extracted DB while they are imported; empty means the system's.
	TempDir    string
	HTTPClient *http.Client
}

// trivyConfig holds the Trivy DB options of a Store.
type trivyConfig struct {
	mu   sync.RWMutex
	opts TrivyDBOptions
}

// SetTrivyDB configures the Trivy DB feed, for RefreshTrivy and uploads of it.
func (s *Store) SetTrivyDB(o TrivyDBOptions) {
	s.trivy.mu.Lock()
	defer s.trivy.mu.Unlock()
	s.trivy.opts = o
}

func (s *Store) trivyOptions() TrivyDBOptions {
	s.trivy.mu.RLock()
	defer s.trivy.mu.RUnlock()
	o := s.trivy.opts
	if o.MaxSize <= 0 {
		o.MaxSize = 8 << 30
	}
	if o.HTTPClient == nil {
		// Hosts the registry's answers name (a token realm, a redirect's target) are checked on the address
		// connected to (remote.GuardedDial).
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DialContext = remote.GuardedDial(&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second})
		o.HTTPClient = &http.Client{Timeout: 30 * time.Minute, Transport: tr}
	}
	return o
}

// RefreshTrivy imports the Trivy DB when it changed since the last import, if the feed is enabled; if it is not,
// it removes the advisories of an earlier import, and the feed. Errors are recorded on the feed (and returned).
// changed reports whether advisories changed.
func (s *Store) RefreshTrivy(ctx context.Context) (changed bool, err error) {
	o := s.trivyOptions()
	if !o.Enabled {
		changed, err = s.dropTrivy(ctx)
		if err != nil {
			err = fmt.Errorf("feed %s: %w", TrivyFeed, err)
		}
		return changed, err
	}
	changed, err = s.refreshTrivy(ctx, o)
	result := "unchanged"
	switch {
	case err != nil:
		result = "error"
		if rerr := s.feedChecked(ctx, TrivyFeed, err); rerr != nil {
			err = errors.Join(err, rerr)
		}
		err = fmt.Errorf("feed %s: %w", TrivyFeed, err)
	case changed:
		result = "imported"
	}
	metrics.VulnTrivyDBRefreshes.WithLabelValues(result).Inc()
	return changed, err
}

func (s *Store) refreshTrivy(ctx context.Context, o TrivyDBOptions) (bool, error) {
	if o.URL == "" && o.Repository == "" {
		return false, nil // uploads only
	}
	families, err := trivyFamiliesNamed(o.Distributions)
	if err != nil {
		return false, err
	}
	prev, err := s.feedETag(ctx, TrivyFeed)
	if err != nil {
		return false, err
	}
	var src trivySource
	if o.URL != "" {
		src, err = newTrivyFile(o.URL)
	} else {
		src, err = newTrivyRegistry(o)
	}
	if err != nil {
		return false, err
	}
	etag, err := src.etag(ctx)
	if err != nil {
		return false, err
	}
	etag += trivyFamiliesKey(families)
	if etag == prev {
		return false, s.feedChecked(ctx, TrivyFeed, nil)
	}
	dir, err := os.MkdirTemp(o.TempDir, "stashyard-trivydb-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	start := time.Now()
	path, meta, err := src.fetch(ctx, dir, o.MaxSize)
	if err != nil {
		return false, err
	}
	metrics.VulnTrivyDBImportDuration.WithLabelValues("download").Observe(time.Since(start).Seconds())
	_, imported, err := s.importTrivyFile(ctx, path, meta, families, etag)
	return imported, err
}

// importTrivyUpload imports a Trivy DB archive (db.tar.gz) uploaded by an administrator.
func (s *Store) importTrivyUpload(ctx context.Context, r io.Reader, maxSize int64) (int, error) {
	o := s.trivyOptions()
	if !o.Enabled {
		return 0, invalid("the Trivy DB is not enabled (vulnerabilities.trivyDB.enabled)")
	}
	families, err := trivyFamiliesNamed(o.Distributions)
	if err != nil {
		return 0, err
	}
	f, _, sum, err := spool(r, maxSize)
	if err != nil {
		return 0, err
	}
	defer cleanup(f)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	dir, err := os.MkdirTemp(o.TempDir, "stashyard-trivydb-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path, meta, err := extractTrivyArchive(f, dir, o.MaxSize)
	if err != nil {
		return 0, err
	}
	n, _, err := s.importTrivyFile(ctx, path, meta, families, "upload:"+sum+trivyFamiliesKey(families))
	return n, err
}

// trivySource is where the DB comes from: its version (etag) is checked before it is fetched.
type trivySource interface {
	etag(ctx context.Context) (string, error)
	// fetch puts the DB file in dir, returning its path and metadata.
	fetch(ctx context.Context, dir string, maxSize int64) (string, trivyMeta, error)
}

// trivyFile reads the DB from a file: a db.tar.gz, or a trivy.db with metadata.json beside it.
type trivyFile struct {
	archive bool
	path    string
}

func newTrivyFile(raw string) (*trivyFile, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || u.Path == "" {
		return nil, fmt.Errorf("vulnerabilities.trivyDB.url %q must be a file:// URL", raw)
	}
	p := filepath.Clean(u.Path)
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		p = filepath.Join(p, "trivy.db")
	}
	return &trivyFile{archive: strings.HasSuffix(p, ".tar.gz") || strings.HasSuffix(p, ".tgz"), path: p}, nil
}

func (t *trivyFile) etag(context.Context) (string, error) {
	st, err := os.Stat(t.path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("file:%d:%d", st.Size(), st.ModTime().UnixNano()), nil
}

func (t *trivyFile) fetch(_ context.Context, dir string, maxSize int64) (string, trivyMeta, error) {
	f, err := os.Open(t.path)
	if err != nil {
		return "", trivyMeta{}, err
	}
	defer func() { _ = f.Close() }()
	if t.archive {
		return extractTrivyArchive(f, dir, maxSize)
	}
	// A copy: Trivy may replace its cache's file while it is read.
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(t.path), "metadata.json"))
	if err != nil {
		return "", trivyMeta{}, fmt.Errorf("%w: %w", ErrInvalidTrivyDB, err)
	}
	var meta trivyMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", trivyMeta{}, fmt.Errorf("%w: metadata.json: %w", ErrInvalidTrivyDB, err)
	}
	path := filepath.Join(dir, "trivy.db")
	return path, meta, copyLimited(path, f, maxSize)
}

// trivyArchiveSlack is what a db.tar.gz may unpack to beyond trivy.db's size cap (metadata.json, headers, and
// whatever else an archive holds), and maxTrivyEntries caps its entries: the archive holds two files.
const (
	trivyArchiveSlack = 64 << 20
	maxTrivyEntries   = 1000
)

// extractTrivyArchive extracts trivy.db and metadata.json from a db.tar.gz into dir.
func extractTrivyArchive(r io.Reader, dir string, maxSize int64) (string, trivyMeta, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return "", trivyMeta{}, fmt.Errorf("%w: %w", ErrInvalidTrivyDB, err)
	}
	// Hardening: trivy.db is capped by copyLimited, but entries skipped here are decompressed too, so the whole
	// stream and its entry count are capped as well.
	tr := unpack.NewTar(zr, maxSize+trivyArchiveSlack, maxTrivyEntries)
	var meta *trivyMeta
	path := ""
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", trivyMeta{}, fmt.Errorf("%w: %w", ErrInvalidTrivyDB, err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		switch filepath.Base(h.Name) {
		case "metadata.json":
			var m trivyMeta
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&m); err != nil {
				return "", trivyMeta{}, fmt.Errorf("%w: metadata.json: %w", ErrInvalidTrivyDB, err)
			}
			meta = &m
		case "trivy.db":
			path = filepath.Join(dir, "trivy.db")
			if err := copyLimited(path, tr, maxSize); err != nil {
				return "", trivyMeta{}, err
			}
		}
	}
	if meta == nil || path == "" {
		return "", trivyMeta{}, fmt.Errorf("%w: the archive must hold trivy.db and metadata.json", ErrInvalidTrivyDB)
	}
	return path, *meta, nil
}

// copyLimited writes r to a new file at path, failing if it is larger than maxSize.
func copyLimited(path string, r io.Reader, maxSize int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: a file in our own temporary directory.
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, maxSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxSize {
		err = fmt.Errorf("%w: trivy.db larger than %d bytes", ErrInvalidTrivyDB, maxSize)
	}
	return err
}

// trivyRegistry pulls the DB from an OCI registry: the manifest names the layer, whose digest is the version.
type trivyRegistry struct {
	o      TrivyDBOptions
	base   string // scheme://host
	repo   string
	ref    string
	host   string
	token  string
	layer  ociDescriptor
	client *http.Client
}

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations"`
}

var (
	ociRepoRE   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	ociTagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	ociDigestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	ociHostRE   = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
)

// ParseTrivyDBRepository checks an OCI reference: <registry>/<repository>(:<tag>|@sha256:<digest>).
func ParseTrivyDBRepository(s string) (host, repo, ref string, err error) {
	host, rest, ok := strings.Cut(s, "/")
	// As docker names them: a registry host has a dot or a port, or is localhost.
	if !ok || !ociHostRE.MatchString(host) || (!strings.ContainsAny(host, ".:") && host != "localhost") {
		return "", "", "", fmt.Errorf("vulnerabilities.trivyDB.repository %q must be <registry>/<repository>:<tag>", s)
	}
	if r, d, ok := strings.Cut(rest, "@"); ok {
		repo, ref = r, d
		if !ociDigestRE.MatchString(ref) {
			return "", "", "", fmt.Errorf("vulnerabilities.trivyDB.repository %q: invalid digest", s)
		}
	} else {
		repo, ref = rest, "latest"
		if i := strings.LastIndex(rest, ":"); i >= 0 {
			repo, ref = rest[:i], rest[i+1:]
		}
		if !ociTagRE.MatchString(ref) {
			return "", "", "", fmt.Errorf("vulnerabilities.trivyDB.repository %q: invalid tag", s)
		}
	}
	if !ociRepoRE.MatchString(repo) {
		return "", "", "", fmt.Errorf("vulnerabilities.trivyDB.repository %q: invalid repository name", s)
	}
	return host, repo, ref, nil
}

func newTrivyRegistry(o TrivyDBOptions) (*trivyRegistry, error) {
	host, repo, ref, err := ParseTrivyDBRepository(o.Repository)
	if err != nil {
		return nil, err
	}
	scheme := "https"
	if o.PlainHTTP {
		scheme = "http"
	}
	// Redirects (a registry's blobs on a CDN) are followed, but never from https to http, and to another host only
	// if it is public (unless the registry itself is internal), as the remote fetcher's (remote.CheckRedirectHop).
	client := *o.HTTPClient
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if req.URL.Scheme != "https" && via[0].URL.Scheme == "https" {
			return fmt.Errorf("refused a redirect from https to %s", req.URL.Redacted())
		}
		return remote.CheckRedirectHop(req, via)
	}
	return &trivyRegistry{o: o, base: scheme + "://" + host, host: host, repo: repo, ref: ref, client: &client}, nil
}

// get requests a registry path, answering a token challenge once.
func (t *trivyRegistry) get(ctx context.Context, path, accept string) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(remote.WithDialCheck(ctx), http.MethodGet, t.base+path, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		switch {
		case t.token != "":
			req.Header.Set("Authorization", "Bearer "+t.token)
		case t.o.Username != "" && attempt > 0:
			req.SetBasicAuth(t.o.Username, t.o.Password)
		}
		res, err := t.client.Do(req) //nolint:gosec // G704: the administrator configures the registry.
		if err != nil {
			return nil, err
		}
		if res.StatusCode != http.StatusUnauthorized || attempt > 0 {
			return res, nil
		}
		challenge := res.Header.Get("WWW-Authenticate")
		_ = res.Body.Close()
		if err := t.authorize(ctx, challenge); err != nil {
			return nil, err
		}
	}
}

// authorize answers a 401's challenge: a Bearer challenge gets a token from its realm (with the credentials only
// when the realm is on the registry's host), a Basic one the credentials.
func (t *trivyRegistry) authorize(ctx context.Context, challenge string) error {
	scheme, params := remote.ParseChallenge(challenge)
	if !strings.EqualFold(scheme, "bearer") {
		if t.o.Username == "" {
			return fmt.Errorf("registry %s needs credentials (vulnerabilities.trivyDB.username)", t.host)
		}
		return nil
	}
	if !remote.ValidTokenChallenge(params["realm"], params["service"], params["scope"]) {
		return fmt.Errorf("registry %s: invalid token challenge", t.host)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || (realm.Scheme != "https" && (realm.Scheme != "http" || !t.o.PlainHTTP)) || realm.Host == "" {
		return fmt.Errorf("registry %s: invalid token realm %q", t.host, params["realm"])
	}
	trusted := realm.Host == t.host
	ctx = remote.WithDialCheck(ctx)
	if !trusted {
		if err := remote.CheckPublicHost(ctx, realm.Hostname()); err != nil {
			return err
		}
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	scope := params["scope"]
	if scope == "" {
		scope = "repository:" + t.repo + ":pull"
	}
	q.Set("scope", scope)
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	if trusted && t.o.Username != "" {
		req.SetBasicAuth(t.o.Username, t.o.Password)
	}
	// The token service's answer counts, not where it redirects: the realm was checked, a redirect's target was not.
	client := *t.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req) //nolint:gosec // G704: the registry's token service.
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("token service %s returned HTTP %d", realm.Host, res.StatusCode)
	}
	var tr struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tr); err != nil {
		return fmt.Errorf("token service %s: %w", realm.Host, err)
	}
	t.token = tr.Token
	if t.token == "" {
		t.token = tr.AccessToken
	}
	if t.token == "" {
		return fmt.Errorf("token service %s returned no token", realm.Host)
	}
	return nil
}

// etag reads the manifest and returns the digest of its DB layer. A manifest pinned by digest must have it.
func (t *trivyRegistry) etag(ctx context.Context) (string, error) {
	res, err := t.get(ctx, "/v2/"+t.repo+"/manifests/"+t.ref,
		"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s/%s:%s manifest: HTTP %d", t.host, t.repo, t.ref, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20+1))
	if err != nil {
		return "", err
	}
	if len(raw) > 4<<20 {
		return "", fmt.Errorf("%w: manifest larger than 4 MiB", ErrInvalidTrivyDB)
	}
	if strings.HasPrefix(t.ref, "sha256:") {
		if sum := sha256.Sum256(raw); "sha256:"+hex.EncodeToString(sum[:]) != t.ref {
			return "", fmt.Errorf("%w: manifest digest sha256:%x, want %s", ErrInvalidTrivyDB, sum, t.ref)
		}
	}
	var m struct {
		Layers []ociDescriptor `json:"layers"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("%w: manifest: %w", ErrInvalidTrivyDB, err)
	}
	for _, l := range m.Layers {
		if l.MediaType == TrivyDBLayerType && ociDigestRE.MatchString(l.Digest) {
			t.layer = l
			return "oci:" + l.Digest, nil
		}
	}
	return "", fmt.Errorf("%w: the manifest has no %s layer", ErrInvalidTrivyDB, TrivyDBLayerType)
}

// fetch downloads the DB layer, extracting it while it arrives, and checks its digest before the DB is used.
func (t *trivyRegistry) fetch(ctx context.Context, dir string, maxSize int64) (string, trivyMeta, error) {
	if t.layer.Size > maxSize {
		return "", trivyMeta{}, fmt.Errorf("%w: layer of %d bytes is larger than %d", ErrInvalidTrivyDB, t.layer.Size, maxSize)
	}
	res, err := t.get(ctx, "/v2/"+t.repo+"/blobs/"+t.layer.Digest, "")
	if err != nil {
		return "", trivyMeta{}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", trivyMeta{}, fmt.Errorf("GET %s/%s layer: HTTP %d", t.host, t.repo, res.StatusCode)
	}
	h := sha256.New()
	body := io.TeeReader(io.LimitReader(res.Body, maxSize+1), h)
	path, meta, err := extractTrivyArchive(body, dir, maxSize)
	if err != nil {
		return "", trivyMeta{}, err
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return "", trivyMeta{}, err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != t.layer.Digest {
		return "", trivyMeta{}, fmt.Errorf("%w: layer digest %s, want %s", ErrInvalidTrivyDB, got, t.layer.Digest)
	}
	return path, meta, nil
}
