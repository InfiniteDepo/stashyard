// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// DefaultScanTTL is how long an image scan stands before the next pull rescans the image in the background, so
// images become blocked when the scanner learns of new vulnerabilities.
const DefaultScanTTL = 24 * time.Hour

// Image is a container image manifest to scan, with access to its blobs.
type Image struct {
	Digest    string
	MediaType string
	// ConfigMediaType is the config's media type: only container images (not Helm charts or other OCI artifacts)
	// are scanned.
	ConfigMediaType string
	Manifest        []byte
	// Blobs are the digests of the config and layers.
	Blobs []string
	// Open returns a blob of the image.
	Open func(ctx context.Context, digest string) (io.ReadCloser, error)
}

// ImageScanner scans the content of a container image.
type ImageScanner interface {
	// Name identifies the scanner in stored results.
	Name() string
	// Scan returns the vulnerabilities found in the image, merged by id.
	Scan(ctx context.Context, img *Image) ([]Finding, error)
}

// imageMediaTypes are the manifest types whose content is scanned: single-platform images. An index is not
// scanned itself; each platform's manifest is, when a client pulls it.
var imageMediaTypes = []string{
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}

// nonImageConfigTypes are config media types of OCI artifacts that are not runnable images (container runtimes
// refuse them), so there is nothing to scan. Any other config type, including legacy and unknown ones, is scanned.
var nonImageConfigTypes = []string{
	"application/vnd.cncf.helm.config.v1+json",
	"application/vnd.oci.empty.v1+json",
	"application/vnd.unknown.config.v1+json",
	"application/vnd.dev.cosign.artifact.sig.v1+json",
	"application/vnd.cncf.notary.signature",
}

// nonImage reports whether img is an OCI artifact rather than a runnable image: nothing to scan. Besides the config
// types above, that is the Trivy DB as its older manifests have it (a Trivy config and nothing but DB layers; the
// current ones have an empty config): a repository mirroring the DB must serve it whatever its gate says, or the
// gate could block its own advisory source. The manifest's artifactType counts for nothing: a runnable image can
// claim any.
func (img *Image) nonImage() bool {
	if slices.Contains(nonImageConfigTypes, img.ConfigMediaType) {
		return true
	}
	if img.ConfigMediaType != TrivyDBArtifactType {
		return false
	}
	var m struct {
		Layers []struct {
			MediaType string `json:"mediaType"`
		} `json:"layers"`
	}
	if json.Unmarshal(img.Manifest, &m) != nil || len(m.Layers) == 0 {
		return false
	}
	for _, l := range m.Layers {
		if l.MediaType != TrivyDBLayerType {
			return false
		}
	}
	return true
}

// IsScannedImage reports whether manifests of mediaType are content-scanned.
func IsScannedImage(mediaType string) bool { return slices.Contains(imageMediaTypes, mediaType) }

// ImageLoader loads the image to scan, when no current scan exists.
type ImageLoader func(ctx context.Context) (*Image, error)

// Scan timing.
const (
	// scanPoll is how often a node waiting for another node's scan of the same image checks for the result.
	scanPoll = 500 * time.Millisecond
	// rescanBackoff spaces out background rescans of an image after one failed.
	rescanBackoff = time.Hour
	// maxScansPerNode caps concurrent scans on a node, each holding a database connection for its lock.
	maxScansPerNode = 4
)

// scanOutcome is the result of one content scan.
type scanOutcome struct {
	Findings []Finding
	// Skipped says why the content could not be scanned, such as an archive over the size limits; the policy
	// counts it as a violation (RuleContentScan).
	Skipped string
}

// scanRun scans one image or archive, returning the scanner's name and its outcome.
type scanRun func(ctx context.Context) (scanner string, out scanOutcome, err error)

// contentScans keeps content scan results in Postgres, by digest: image manifests in image_scans, package archives
// in archive_scans. A first scan runs once per node and once across the cluster; results are shared by every
// repository holding the content.
type contentScans struct {
	pool *pgxpool.Pool
	// kind is "image" or "archive": it names the table (<kind>_scans) and the lock.
	kind string
	ttl  time.Duration
	// timeout bounds a scan, including waiting for another node's.
	timeout time.Duration
	log     func(msg string, args ...any)
	now     func() time.Time

	// slots caps the scans running on this node, each holding a pool connection for its lock.
	slots chan struct{}

	mu      sync.Mutex
	pending map[string]bool
	flights map[string]*scanFlight
}

// acquire takes a scan slot, returning its release.
func (s *contentScans) acquire(ctx context.Context) (func(), error) {
	select {
	case s.slots <- struct{}{}:
		return func() { <-s.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// scanFlight is a first scan in progress on this node, shared by every request for the image.
type scanFlight struct {
	done chan struct{}
	out  scanOutcome
	err  error
}

// stored returns the stored outcome of digest and whether a background rescan is due: the scan is older than
// the TTL and no rescan failed recently. ok is false if the content was never scanned.
func (s *contentScans) stored(ctx context.Context, q db.Conn, digest string) (out scanOutcome, stale, ok bool, err error) {
	var raw []byte
	var at time.Time
	var attempted *time.Time
	err = q.QueryRow(ctx, "SELECT findings, skipped, scanned_at, attempted_at FROM "+s.kind+"_scans WHERE digest = $1", digest).
		Scan(&raw, &out.Skipped, &at, &attempted)
	if errors.Is(err, pgx.ErrNoRows) {
		return scanOutcome{}, false, false, nil
	}
	if err != nil {
		return scanOutcome{}, false, false, err
	}
	if err := json.Unmarshal(raw, &out.Findings); err != nil {
		return scanOutcome{}, false, false, err
	}
	now := s.now()
	stale = now.Sub(at) > s.ttl && (attempted == nil || now.Sub(*attempted) > rescanBackoff)
	return out, stale, true, nil
}

func (s *contentScans) scan(ctx context.Context, q db.Conn, digest string, run scanRun) (scanOutcome, error) {
	scanner, out, err := run(ctx)
	if err != nil {
		return scanOutcome{}, fmt.Errorf("scan %s %s: %w", s.kind, digest, err)
	}
	if out.Findings == nil {
		out.Findings = []Finding{}
	}
	raw, err := json.Marshal(out.Findings)
	if err != nil {
		return scanOutcome{}, err
	}
	if _, err := q.Exec(ctx, `INSERT INTO `+s.kind+`_scans (digest, scanner, findings, skipped) VALUES ($1, $2, $3, $4)
		ON CONFLICT (digest) DO UPDATE SET scanner = excluded.scanner, findings = excluded.findings,
			skipped = excluded.skipped, scanned_at = now(), attempted_at = NULL`,
		digest, scanner, raw, out.Skipped); err != nil {
		return scanOutcome{}, err
	}
	s.log(s.kind+" scanned", "digest", digest, "scanner", scanner, "findings", len(out.Findings), "skipped", out.Skipped)
	return out, nil
}

// imageRun scans the image load returns, unless it is an OCI artifact that is not an image.
func imageRun(scanner ImageScanner, load ImageLoader) scanRun {
	return func(ctx context.Context) (string, scanOutcome, error) {
		img, err := load(ctx)
		if err != nil {
			return "", scanOutcome{}, fmt.Errorf("load image: %w", err)
		}
		if img.nonImage() {
			return "none", scanOutcome{}, nil // an OCI artifact, not an image: nothing to scan
		}
		start := time.Now()
		findings, err := scanner.Scan(ctx, img)
		result := "ok"
		if err != nil {
			result = "error"
		}
		metrics.VulnScanDuration.WithLabelValues(scanner.Name(), result).Observe(time.Since(start).Seconds())
		return scanner.Name(), scanOutcome{Findings: findings}, err
	}
}

// outcome returns the stored scan of digest, or a first scan made now. A stale scan is returned and refreshed in
// the background.
func (s *contentScans) outcome(ctx context.Context, digest string, run scanRun) (scanOutcome, error) {
	out, stale, ok, err := s.stored(ctx, s.pool, digest)
	if err != nil {
		return scanOutcome{}, err
	}
	if ok {
		if stale {
			s.refresh(digest, run)
		}
		return out, nil
	}
	fl := s.flight(digest, run)
	select {
	case <-fl.done:
		return fl.out, fl.err
	case <-ctx.Done():
		return scanOutcome{}, ctx.Err()
	}
}

// flight starts, or joins, this node's first scan of digest. The scan runs on its own context, so a client giving
// up does not cancel it for the others.
func (s *contentScans) flight(digest string, run scanRun) *scanFlight {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fl := s.flights[digest]; fl != nil {
		return fl
	}
	fl := &scanFlight{done: make(chan struct{})}
	s.flights[digest] = fl
	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.flights, digest)
			s.mu.Unlock()
			close(fl.done)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
		defer cancel()
		fl.out, fl.err = s.scanOnce(ctx, digest, run)
	}()
	return fl
}

// scanOnce scans digest unless another node is, in which case it waits for that node's result. Waiting holds no
// database connection: it polls a try-lock.
func (s *contentScans) scanOnce(ctx context.Context, digest string, run scanRun) (scanOutcome, error) {
	key := db.LockKey(s.kind+"scan", digest)
	for {
		f, _, ok, err := s.stored(ctx, s.pool, digest)
		if err != nil || ok {
			return f, err
		}
		release, err := s.acquire(ctx)
		if err != nil {
			return scanOutcome{}, err
		}
		acquired, err := db.TryLock(ctx, s.pool, key, func(ctx context.Context, conn *pgxpool.Conn) error {
			var ok bool
			if f, _, ok, err = s.stored(ctx, conn, digest); err != nil || ok {
				return err
			}
			f, err = s.scan(ctx, conn, digest, run)
			return err
		})
		release()
		if err != nil || acquired {
			return f, err
		}
		select {
		case <-time.After(scanPoll):
		case <-ctx.Done():
			return scanOutcome{}, ctx.Err()
		}
	}
}

// refresh rescans digest in the background unless a rescan is already running somewhere. A failed rescan is
// recorded, so the next one waits rescanBackoff.
func (s *contentScans) refresh(digest string, run scanRun) {
	s.mu.Lock()
	if s.pending[digest] {
		s.mu.Unlock()
		return
	}
	s.pending[digest] = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.pending, digest)
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
		defer cancel()
		release, err := s.acquire(ctx)
		if err != nil {
			return
		}
		defer release()
		if _, err := db.TryLock(ctx, s.pool, db.LockKey(s.kind+"scan", digest), func(ctx context.Context, conn *pgxpool.Conn) error {
			if _, stale, ok, err := s.stored(ctx, conn, digest); err != nil || (ok && !stale) {
				return err
			}
			_, err := s.scan(ctx, conn, digest, run)
			if err != nil {
				_, _ = conn.Exec(ctx, "UPDATE "+s.kind+"_scans SET attempted_at = now() WHERE digest = $1", digest)
			}
			return err
		}); err != nil {
			s.log(s.kind+" rescan failed; the previous scan stands", "digest", digest, "err", err)
		}
	}()
}

// CheckImage evaluates a pull of an image manifest through rp: its content scan (made now if the image was never
// scanned) against the policy and exceptions. It returns nil when the gate does not apply: the policy is off, no
// scanner is configured, or the manifest is not a single-platform image.
func (g *Gate) CheckImage(ctx context.Context, rp *repo.Repository, path, digest, mediaType string, load ImageLoader) (*Decision, error) {
	if g.scans == nil || g.Policy(rp).Mode == repo.VulnOff || !IsScannedImage(mediaType) {
		return nil, nil
	}
	out, err := g.scans.outcome(ctx, digest, imageRun(g.opts.Scanner, load))
	if err != nil {
		return nil, err
	}
	excs, err := g.exceptions(ctx)
	if err != nil {
		return nil, err
	}
	return evaluate(g.Policy(rp), Subject{Repository: rp.Name, Path: path, Digest: digest}, out.Findings, excs, g.now()), nil
}

// storedImageFindings returns the stored scan of an image manifest, without scanning, for reports and checks.
func (g *Gate) storedImageFindings(ctx context.Context, digest, mediaType string) ([]Finding, bool, error) {
	if g.scans == nil || !IsScannedImage(mediaType) {
		return nil, false, nil
	}
	out, _, ok, err := g.scans.stored(ctx, g.store.pool, digest)
	return out.Findings, ok, err
}

// Trivy scans images with the Trivy command line, in standalone mode with its own database (optionally offline)
// or as a client of a Trivy server that holds the database.
//
// Scans run in parallel and never update a database themselves (--skip-db-update, --skip-java-db-update): Trivy's
// databases are files that one process at a time may replace. RefreshDB downloads both while no scan runs, at the
// first scan and every dbMaxAge after (the node also calls it on a timer).
type Trivy struct {
	// Path is the trivy executable.
	Path string
	// Server is the URL of a Trivy server; empty scans standalone.
	Server string
	// CacheDir holds Trivy's databases. Empty means Trivy's default (~/.cache/trivy).
	CacheDir string
	// Offline never downloads databases: they are imported into CacheDir (air-gapped installs).
	Offline bool
	// Timeout bounds one scan.
	Timeout time.Duration

	// dbMu is held exclusively while the databases are downloaded, and shared by scans.
	dbMu sync.RWMutex
	// stateMu guards when the databases were last refreshed, and last tried.
	stateMu              sync.Mutex
	refreshed, attempted time.Time
}

const (
	// dbMaxAge is how often Trivy's databases are refreshed (Trivy publishes them every 6 hours).
	dbMaxAge = 12 * time.Hour
	// dbRetry spaces out refreshes after one failed; scans meanwhile use the databases already there.
	dbRetry = 10 * time.Minute
)

// Name implements ImageScanner.
func (t *Trivy) Name() string { return "trivy" }

func (t *Trivy) cacheDir() string {
	if t.CacheDir != "" {
		return t.CacheDir
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "trivy")
	}
	return ""
}

func (t *Trivy) run(ctx context.Context, args ...string) ([]byte, error) {
	base := []string{"--quiet", "--skip-version-check", "--disable-telemetry"}
	if t.CacheDir != "" {
		base = append(base, "--cache-dir", t.CacheDir)
	}
	cmd := exec.CommandContext(ctx, t.Path, append(append(args[:1:1], base...), args[1:]...)...) // #nosec G204 -- the executable is the operator's configuration
	cmd.Env = trivyEnv(os.Environ(), runtime.GOOS == "windows")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[len(msg)-500:]
		}
		return nil, fmt.Errorf("trivy: %w: %s", err, msg)
	}
	return out.Bytes(), nil
}

// trivyEnvNames are the variables Trivy is given from the node's environment (hardening): what it needs to run, reach
// its databases through a proxy and authenticate to registries and clouds, and its own TRIVY_* settings, with the
// prefixes in trivyEnvPrefixes. Nothing else of the node's, such as its secrets, reaches it.
var trivyEnvNames = map[string]bool{
	"PATH": true, "HOME": true, "TMPDIR": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	// Trivy's default cache directory follows it, as cacheDir (os.UserCacheDir) does.
	"XDG_CACHE_HOME": true,
	"HTTP_PROXY":     true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
	"DOCKER_CONFIG": true, "GITHUB_TOKEN": true,
}

// trivyEnvPrefixes are the prefixes of further variables Trivy is given: its own settings and the cloud SDKs'.
var trivyEnvPrefixes = []string{"TRIVY_", "AWS_", "AZURE_", "GOOGLE_"}

// trivyWindowsEnvNames are the variables Trivy also needs on Windows, in upper case: there, names match in any case.
var trivyWindowsEnvNames = map[string]bool{
	"LOCALAPPDATA": true, "USERPROFILE": true, "TEMP": true, "TMP": true, "SYSTEMROOT": true,
}

// trivyEnv returns the entries of env (KEY=value) that Trivy is given; windows matches names in any case and adds
// trivyWindowsEnvNames.
func trivyEnv(env []string, windows bool) []string {
	out := []string{}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if windows {
			k = strings.ToUpper(k)
		}
		ok := trivyEnvNames[k] || (windows && trivyWindowsEnvNames[k])
		for _, p := range trivyEnvPrefixes {
			ok = ok || strings.HasPrefix(k, p)
		}
		if ok {
			out = append(out, kv)
		}
	}
	return out
}

// refreshDue reports whether the databases should be refreshed now.
func (t *Trivy) refreshDue() bool {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	now := time.Now()
	return now.Sub(t.refreshed) >= dbMaxAge && now.Sub(t.attempted) >= dbRetry
}

// RefreshDB downloads the vulnerability and Java databases when they are due (at start, then every dbMaxAge),
// while no scan runs, so scans themselves never download and can share the cache. A Trivy server and offline
// installs keep their own databases.
func (t *Trivy) RefreshDB(ctx context.Context) error {
	if t.Offline || t.Server != "" || !t.refreshDue() {
		return nil
	}
	t.dbMu.Lock()
	defer t.dbMu.Unlock()
	if !t.refreshDue() {
		return nil
	}
	_, err := t.run(ctx, "image", "--download-db-only")
	if err == nil {
		_, err = t.run(ctx, "image", "--download-java-db-only")
	}
	t.stateMu.Lock()
	if err == nil {
		t.refreshed = time.Now()
	} else {
		t.attempted = time.Now()
	}
	t.stateMu.Unlock()
	if err != nil {
		if _, serr := os.Stat(filepath.Join(t.cacheDir(), "db", "trivy.db")); serr == nil {
			return nil // scan with the databases already there; the refresh is retried after dbRetry
		}
	}
	return err
}

// Scan implements ImageScanner: it writes the image as an OCI layout to a temporary directory and scans that.
func (t *Trivy) Scan(ctx context.Context, img *Image) ([]Finding, error) {
	return t.scan(ctx, "image", func(ctx context.Context) (string, func(), error) {
		dir, err := os.MkdirTemp("", "stashyard-scan-")
		if err != nil {
			return "", nil, err
		}
		cleanup := func() { _ = os.RemoveAll(dir) }
		if err := writeLayout(ctx, dir, img); err != nil {
			cleanup()
			return "", nil, err
		}
		return dir, cleanup, nil
	}, "--input")
}

// ScanDir implements ArchiveScanner: it scans the files under dir as a root filesystem, so packages installed or
// vendored there (package.json, jars, Python metadata, gemspecs, Go and Rust binaries) are found.
func (t *Trivy) ScanDir(ctx context.Context, dir string) ([]Finding, error) {
	return t.scan(ctx, "rootfs", func(context.Context) (string, func(), error) { return dir, func() {}, nil })
}

// scan runs `trivy <command>` on the target prepare returns (after flag, if set) and parses its report.
func (t *Trivy) scan(ctx context.Context, command string, prepare func(context.Context) (string, func(), error), flag ...string) ([]Finding, error) {
	if t.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.Timeout)
		defer cancel()
	}
	if err := t.RefreshDB(ctx); err != nil {
		return nil, err
	}
	target, cleanup, err := prepare(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	args := []string{command, "--format", "json", "--scanners", "vuln", "--skip-db-update", "--cache-backend", "memory"}
	if t.Server != "" {
		// The server holds the databases: nothing to share or protect here.
		args = append(args, "--server", t.Server)
	} else {
		args = append(args, "--skip-java-db-update")
		if t.Offline {
			args = append(args, "--offline-scan")
		}
		t.dbMu.RLock()
		defer t.dbMu.RUnlock()
	}
	out, err := t.run(ctx, append(append(args, flag...), target)...)
	if err != nil {
		return nil, err
	}
	return parseTrivy(out)
}

// writeLayout writes img as an OCI image layout in dir.
func writeLayout(ctx context.Context, dir string, img *Image) error {
	put := func(digest string, r io.Reader) error {
		algo, hex, ok := strings.Cut(digest, ":")
		if !ok || !blob.ValidDigest(digest) {
			return fmt.Errorf("invalid digest %q", digest)
		}
		p := filepath.Join(dir, "blobs", algo, hex)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- validated digest
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, r); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
	if err := put(img.Digest, bytes.NewReader(img.Manifest)); err != nil {
		return err
	}
	for _, d := range img.Blobs {
		rc, err := img.Open(ctx, d)
		if err != nil {
			return fmt.Errorf("blob %s: %w", d, err)
		}
		err = put(d, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []map[string]any{
		{"mediaType": img.MediaType, "digest": img.Digest, "size": len(img.Manifest)},
	}})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), index, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600)
}

// trivyReport is the part of Trivy's JSON report the gate reads.
type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string   `json:"VulnerabilityID"`
			PkgName          string   `json:"PkgName"`
			InstalledVersion string   `json:"InstalledVersion"`
			FixedVersion     string   `json:"FixedVersion"`
			Severity         string   `json:"Severity"`
			Title            string   `json:"Title"`
			References       []string `json:"References"`
			CVSS             map[string]struct {
				V3Score float64 `json:"V3Score"`
			} `json:"CVSS"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// parseTrivy reads a Trivy JSON report into findings, one per vulnerability id across packages, most severe first.
func parseTrivy(b []byte) ([]Finding, error) {
	var rep trivyReport
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, fmt.Errorf("trivy report: %w", err)
	}
	byID := map[string]*Finding{}
	pkgs := map[string][]string{}
	var order []string
	for _, res := range rep.Results {
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" {
				continue
			}
			f := byID[v.VulnerabilityID]
			if f == nil {
				f = &Finding{ID: v.VulnerabilityID, Severity: Unknown}
				byID[v.VulnerabilityID] = f
				order = append(order, v.VulnerabilityID)
			}
			if sev := strings.ToLower(v.Severity); slices.Contains(Severities, sev) && severityRank(sev) > severityRank(f.Severity) {
				f.Severity = sev
			}
			if f.Summary == "" {
				f.Summary = v.Title
			}
			for _, c := range v.CVSS {
				f.Score = max(f.Score, c.V3Score)
			}
			pkg := v.PkgName + " " + v.InstalledVersion
			if !slices.Contains(pkgs[f.ID], pkg) {
				pkgs[f.ID] = append(pkgs[f.ID], pkg)
			}
			for _, fx := range strings.Split(v.FixedVersion, ",") {
				if fx = strings.TrimSpace(fx); fx != "" {
					if s := v.PkgName + " " + fx; !slices.Contains(f.Fixed, s) {
						f.Fixed = append(f.Fixed, s)
					}
				}
			}
			for _, r := range v.References {
				if len(f.Refs) < 5 && !slices.Contains(f.Refs, r) {
					f.Refs = append(f.Refs, r)
				}
			}
		}
	}
	out := make([]Finding, 0, len(order))
	for _, id := range order {
		f := byID[id]
		in := "in " + strings.Join(pkgs[id], ", ")
		if f.Summary != "" {
			f.Summary += " (" + in + ")"
		} else {
			f.Summary = in
		}
		out = append(out, *f)
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		if c := severityRank(b.Severity) - severityRank(a.Severity); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}
