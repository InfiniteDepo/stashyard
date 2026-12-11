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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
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

// imageConfigTypes are the config media types of container images.
var imageConfigTypes = []string{
	"application/vnd.oci.image.config.v1+json",
	"application/vnd.docker.container.image.v1+json",
}

// IsScannedImage reports whether manifests of mediaType are content-scanned.
func IsScannedImage(mediaType string) bool { return slices.Contains(imageMediaTypes, mediaType) }

// ImageLoader loads the image to scan, when no current scan exists.
type ImageLoader func(ctx context.Context) (*Image, error)

// imageScans keeps scan results in Postgres, by manifest digest.
type imageScans struct {
	pool    *pgxpool.Pool
	scanner ImageScanner
	ttl     time.Duration
	log     func(msg string, args ...any)
	now     func() time.Time

	mu      sync.Mutex
	pending map[string]bool
}

// stored returns the stored findings of digest and whether they are older than the TTL. ok is false if the image
// was never scanned.
func (s *imageScans) stored(ctx context.Context, q db.Conn, digest string) (findings []Finding, stale, ok bool, err error) {
	var raw []byte
	var at time.Time
	err = q.QueryRow(ctx, "SELECT findings, scanned_at FROM image_scans WHERE digest = $1", digest).Scan(&raw, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	if err := json.Unmarshal(raw, &findings); err != nil {
		return nil, false, false, err
	}
	return findings, s.now().Sub(at) > s.ttl, true, nil
}

func (s *imageScans) scan(ctx context.Context, q db.Conn, digest string, load ImageLoader) ([]Finding, error) {
	img, err := load(ctx)
	if err != nil {
		return nil, fmt.Errorf("load image %s: %w", digest, err)
	}
	scanner := s.scanner.Name()
	var findings []Finding
	if slices.Contains(imageConfigTypes, img.ConfigMediaType) {
		if findings, err = s.scanner.Scan(ctx, img); err != nil {
			return nil, fmt.Errorf("scan image %s: %w", digest, err)
		}
	} else {
		scanner = "none" // an OCI artifact, not an image: nothing to scan
	}
	if findings == nil {
		findings = []Finding{}
	}
	raw, err := json.Marshal(findings)
	if err != nil {
		return nil, err
	}
	if _, err := q.Exec(ctx, `INSERT INTO image_scans (digest, scanner, findings) VALUES ($1, $2, $3)
		ON CONFLICT (digest) DO UPDATE SET scanner = excluded.scanner, findings = excluded.findings, scanned_at = now()`,
		digest, scanner, raw); err != nil {
		return nil, err
	}
	s.log("image scanned", "digest", digest, "scanner", scanner, "findings", len(findings))
	return findings, nil
}

// findings returns the image's findings: the stored scan, or a scan made now, one node at a time per image. A
// stale scan is returned and refreshed in the background.
func (s *imageScans) findings(ctx context.Context, digest string, load ImageLoader) ([]Finding, error) {
	f, stale, ok, err := s.stored(ctx, s.pool, digest)
	if err != nil {
		return nil, err
	}
	if ok {
		if stale {
			s.refresh(digest, load)
		}
		return f, nil
	}
	err = db.WithLock(ctx, s.pool, db.LockKey("imagescan", digest), func(conn *pgxpool.Conn) error {
		var ok bool
		if f, _, ok, err = s.stored(ctx, conn, digest); err != nil || ok {
			return err
		}
		f, err = s.scan(ctx, conn, digest, load)
		return err
	})
	return f, err
}

// refresh rescans digest in the background unless a rescan is already running somewhere.
func (s *imageScans) refresh(digest string, load ImageLoader) {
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
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if _, err := db.TryLock(ctx, s.pool, db.LockKey("imagescan", digest), func(conn *pgxpool.Conn) error {
			if _, stale, ok, err := s.stored(ctx, conn, digest); err != nil || (ok && !stale) {
				return err
			}
			_, err := s.scan(ctx, conn, digest, load)
			return err
		}); err != nil {
			s.log("image rescan failed; the previous scan stands", "digest", digest, "err", err)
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
	findings, err := g.scans.findings(ctx, digest, load)
	if err != nil {
		return nil, err
	}
	excs, err := g.exceptions(ctx)
	if err != nil {
		return nil, err
	}
	return evaluate(g.Policy(rp), Subject{Repository: rp.Name, Path: path, Digest: digest}, findings, excs, g.now()), nil
}

// storedImageFindings returns the stored scan of an image manifest, without scanning, for reports and checks.
func (g *Gate) storedImageFindings(ctx context.Context, digest, mediaType string) ([]Finding, bool, error) {
	if g.scans == nil || !IsScannedImage(mediaType) {
		return nil, false, nil
	}
	f, _, ok, err := g.scans.stored(ctx, g.store.pool, digest)
	return f, ok, err
}

// Trivy scans images with the Trivy command line, in standalone mode with its own database (optionally offline)
// or as a client of a Trivy server that holds the database.
type Trivy struct {
	// Path is the trivy executable.
	Path string
	// Server is the URL of a Trivy server; empty scans standalone.
	Server string
	// CacheDir holds Trivy's database and cache in standalone mode.
	CacheDir string
	// Offline skips database downloads and updates: the database is imported into CacheDir (air-gapped installs).
	Offline bool
	// Timeout bounds one scan.
	Timeout time.Duration
}

// Name implements ImageScanner.
func (t *Trivy) Name() string { return "trivy" }

// Scan implements ImageScanner: it writes the image as an OCI layout to a temporary directory and scans that.
func (t *Trivy) Scan(ctx context.Context, img *Image) ([]Finding, error) {
	dir, err := os.MkdirTemp("", "stashyard-scan-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := writeLayout(ctx, dir, img); err != nil {
		return nil, err
	}
	if t.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.Timeout)
		defer cancel()
	}
	args := []string{"image", "--input", dir, "--format", "json", "--quiet", "--scanners", "vuln"}
	if t.Server != "" {
		args = append(args, "--server", t.Server)
	} else {
		if t.CacheDir != "" {
			args = append(args, "--cache-dir", t.CacheDir)
		}
		if t.Offline {
			args = append(args, "--skip-db-update", "--offline-scan")
		}
	}
	cmd := exec.CommandContext(ctx, t.Path, args...) // #nosec G204 -- the executable is the operator's configuration
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[len(msg)-500:]
		}
		return nil, fmt.Errorf("trivy: %w: %s", err, msg)
	}
	return parseTrivy(out.Bytes())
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
