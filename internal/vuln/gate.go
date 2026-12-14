// SPDX-License-Identifier: Apache-2.0

// Package vuln is the vulnerability gate (requirements §6, ADR 0012): OSV advisories in Postgres, matching by
// package coordinates, per-repository policies, exceptions, re-evaluation and reports.
package vuln

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/cache"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Options configures a Gate.
type Options struct {
	// Policy is the global policy; repositories override parts of it. GlobalPolicy, if set, returns the current
	// global policy instead (one an admin can change at run time).
	Policy       repo.VulnPolicy
	GlobalPolicy func() repo.VulnPolicy
	// ExceptionMaxLifetime caps how far ahead an exception may expire.
	ExceptionMaxLifetime time.Duration
	// PublicURL is used for links in blocked responses.
	PublicURL string
	// Actor names the caller of a request and its address, for the event log.
	Actor func(r *http.Request) (name, ip string)
	// Changed is called when artifacts with package coordinates were added, to schedule re-evaluation.
	Changed func()
	// Scanner scans container images before their manifests are first served; nil disables content scans.
	Scanner ImageScanner
	// ScanTTL is how long an image scan stands before a pull rescans in the background (default 24h).
	ScanTTL time.Duration
	// ScanTimeout bounds one image or archive scan, including waiting for another node's (default 15m).
	ScanTimeout time.Duration
	// ArchiveScanner scans the content of package archives before they are first served; nil disables archive
	// scans. OpenBlob must be set with it.
	ArchiveScanner ArchiveScanner
	// ArchiveLimits bound archive scans (default DefaultArchiveLimits).
	ArchiveLimits ArchiveLimits
	// ArchiveTempDir holds the archives being scanned and their extracted files; "" is the system's temporary
	// directory.
	ArchiveTempDir string
	// OpenBlob reads a stored blob, for archive scans.
	OpenBlob func(ctx context.Context, digest string, size int64) (io.ReadCloser, error)
	// Blocked, if set, runs for a blocked download in the transaction that records it in the event log, so what
	// it writes (the webhook outbox) is committed exactly when the event is.
	Blocked func(ctx context.Context, tx pgx.Tx, b BlockedDownload) error
	Logger  *slog.Logger
}

// BlockedDownload describes a download the gate refused.
type BlockedDownload struct {
	Repository string
	Path       string
	Digest     string
	PURL       string
	Severity   string
	Advisories []string
	Rules      []string
	Actor      string
}

// Gate checks downloads against advisories and policies.
type Gate struct {
	store *Store
	opts  Options
	cands *cache.Cache[[]candidate]
	excs  *cache.Cache[[]*Exception]
	scans *contentScans
	// archives holds package archive scans; nil when they are off.
	archives *contentScans
	now      func() time.Time
	// unplacedLog holds when an unchecked distribution package was last logged, by repository name.
	unplacedLog sync.Map
}

// NewGate returns a Gate. With a bus, cached advisories and exceptions are dropped on changes from any node.
func NewGate(store *Store, bus *notify.Bus, opts Options) *Gate {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.ExceptionMaxLifetime <= 0 {
		opts.ExceptionMaxLifetime = 365 * 24 * time.Hour
	}
	g := &Gate{store: store, opts: opts, cands: cache.New[[]candidate](10 * time.Minute),
		excs: cache.New[[]*Exception](time.Minute), now: time.Now}
	if opts.ScanTTL <= 0 {
		opts.ScanTTL = DefaultScanTTL
	}
	if opts.ScanTimeout <= 0 {
		opts.ScanTimeout = 15 * time.Minute
	}
	if opts.ArchiveLimits == (ArchiveLimits{}) {
		opts.ArchiveLimits = DefaultArchiveLimits
	}
	g.opts = opts
	// Image and archive scans share the node's scan slots.
	slots := make(chan struct{}, maxScansPerNode)
	newScans := func(kind string) *contentScans {
		return &contentScans{pool: store.pool, kind: kind, ttl: opts.ScanTTL, timeout: opts.ScanTimeout,
			log: opts.Logger.Info, now: func() time.Time { return g.now() }, pending: map[string]bool{},
			flights: map[string]*scanFlight{}, slots: slots}
	}
	if opts.Scanner != nil {
		g.scans = newScans("image")
	}
	if opts.ArchiveScanner != nil && opts.OpenBlob != nil {
		g.archives = newScans("archive")
	}
	if bus != nil {
		bus.Subscribe(Topic, func(string) { g.reset() })
		bus.OnReset(g.reset)
	}
	return g
}

func (g *Gate) reset() {
	g.cands.Clear()
	g.excs.Clear()
}

// Changed schedules re-evaluation of stored artifacts, e.g. after an upload with package coordinates.
func (g *Gate) Changed() {
	if g.opts.Changed != nil {
		g.opts.Changed()
	}
}

// Store returns the advisory store.
func (g *Gate) Store() *Store { return g.store }

// ExceptionMaxLifetime is the longest an exception may last.
func (g *Gate) ExceptionMaxLifetime() time.Duration { return g.opts.ExceptionMaxLifetime }

// Policy returns the effective policy of rp.
func (g *Gate) Policy(rp *repo.Repository) Policy {
	global := g.opts.Policy
	if g.opts.GlobalPolicy != nil {
		global = g.opts.GlobalPolicy()
	}
	return Effective(global, rp)
}

// Findings returns the known vulnerabilities of a package version, merged by alias, most severe first.
func (g *Gate) Findings(ctx context.Context, pkg Package) ([]Finding, error) {
	var all []candidate
	arch := pkg.arch()
	for _, name := range pkg.matchNames() {
		key := pkg.Ecosystem + "\x00" + name
		// A source package's advisories hold source versions, which may differ from the binary's (gcc 4:12.2.0-3
		// is built from gcc-defaults 1.203).
		version := ""
		if name == pkg.Source && pkg.SourceVersion != "" {
			version = pkg.SourceVersion
		}
		cands, ok := g.cands.Get(key)
		if !ok {
			var err error
			if cands, err = g.store.candidates(ctx, pkg.Ecosystem, name); err != nil {
				return nil, err
			}
			g.cands.Set(key, cands)
		}
		for _, c := range cands { // an advisory naming both the binary and its source merges into one finding
			c.version, c.arch = version, arch
			all = append(all, c)
		}
	}
	return match(all, pkg.Version), nil
}

// PackageAdvisories returns every advisory naming a package in an ecosystem, whatever its version, once each with
// every affected entry that names the package (in Affected; an OSV record may name a package in several), for
// clients that match versions themselves (composer audit, dart pub).
func (g *Gate) PackageAdvisories(ctx context.Context, eco, name string) ([]Advisory, error) {
	key := eco + "\x00" + name
	cands, ok := g.cands.Get(key)
	if !ok {
		var err error
		if cands, err = g.store.candidates(ctx, eco, name); err != nil {
			return nil, err
		}
		g.cands.Set(key, cands)
	}
	out := make([]Advisory, 0, len(cands))
	index := map[string]int{}
	for _, c := range cands {
		key := c.adv.Source + "\x00" + c.adv.ID
		if i, seen := index[key]; seen {
			out[i].Affected = append(out[i].Affected, c.aff)
			continue
		}
		a := c.adv
		a.Affected = []Affected{c.aff}
		index[key] = len(out)
		out = append(out, a)
	}
	for i := range out {
		out[i].Attributions = out[i].attributions(out[i].Affected)
	}
	return out, nil
}

func (g *Gate) exceptions(ctx context.Context) ([]*Exception, error) {
	if e, ok := g.excs.Get(""); ok {
		return e, nil
	}
	e, err := g.store.ListExceptions(ctx, false)
	if err != nil {
		return nil, err
	}
	g.excs.Set("", e)
	return e, nil
}

// SubjectOf describes artifact a in repository rp for evaluation.
func SubjectOf(rp *repo.Repository, a *artifact.Artifact) Subject {
	s := Subject{Repository: rp.Name, Path: a.Path, Digest: a.Digest, Licenses: a.Licenses, PublishedAt: a.PublishedAt,
		Archive: a.PURL != "" && IsScannedArchive(a.Path)}
	if IsScannedImage(a.ContentType) {
		s.MediaType = a.ContentType
	}
	if a.PURL != "" {
		if pkg, err := ParsePURL(a.PURL); err == nil {
			s.Package = &pkg
		}
	}
	return s
}

// Evaluate applies rp's policy to the subject, whatever the mode.
func (g *Gate) Evaluate(ctx context.Context, rp *repo.Repository, s Subject) (*Decision, error) {
	var findings []Finding
	if s.Package != nil {
		var err error
		if findings, err = g.Findings(ctx, *s.Package); err != nil {
			return nil, err
		}
	}
	if s.MediaType != "" {
		scanned, _, err := g.storedImageFindings(ctx, s.Digest, s.MediaType)
		if err != nil {
			return nil, err
		}
		findings = append(findings, scanned...)
	}
	if s.Archive && g.archives != nil {
		out, _, _, err := g.archives.stored(ctx, g.store.pool, s.Digest)
		if err != nil {
			return nil, err
		}
		findings = mergeFindings(findings, out.Findings)
		s.Unscanned = out.Skipped
	}
	excs, err := g.exceptions(ctx)
	if err != nil {
		return nil, err
	}
	return evaluate(g.Policy(rp), s, findings, excs, g.now()), nil
}

// Check evaluates a download of artifact a requested through repository rp. It returns nil when the gate does not
// apply: the policy is off, or the artifact has no package coordinates, license, publish time or image scan.
// Image manifests are checked against their stored scan; the registry scans them with CheckImage first. Package
// archives are content-scanned now if archive scans are on and the archive was never scanned.
func (g *Gate) Check(ctx context.Context, rp *repo.Repository, a *artifact.Artifact) (*Decision, error) {
	mode := g.Policy(rp).Mode
	if mode == repo.VulnOff || (a.PURL == "" && len(a.Licenses) == 0 && a.PublishedAt == nil &&
		(g.scans == nil || !IsScannedImage(a.ContentType))) {
		return nil, nil
	}
	s := SubjectOf(rp, a)
	if s.Archive && g.archives != nil {
		open := func(ctx context.Context) (io.ReadCloser, error) { return g.opts.OpenBlob(ctx, a.Digest, a.Size) }
		if _, err := g.archives.outcome(ctx, a.Digest, archiveRun(g.opts.ArchiveScanner, g.opts.ArchiveLimits, g.opts.ArchiveTempDir, a.Path, a.Size, open)); err != nil {
			if mode == repo.VulnBlock {
				return nil, err // never fail open: the download is refused
			}
			g.opts.Logger.Warn("archive content scan failed; report-only mode serves it unscanned",
				"repository", rp.Name, "path", a.Path, "err", err)
		}
	}
	if s.Package == nil && a.PURL != "" {
		g.unplaced(rp, a)
	}
	return g.Evaluate(ctx, rp, s)
}

// unplaced counts, and logs (once an hour per repository), a download of a distribution package whose package URL
// names no release: the gate has no advisories for it, so it is served unchecked.
func (g *Gate) unplaced(rp *repo.Repository, a *artifact.Artifact) {
	p, err := packageurl.FromString(a.PURL)
	if err != nil || !distroType(p.Type) {
		return
	}
	metrics.VulnUnplaced.WithLabelValues(rp.Name, p.Type).Inc()
	now := g.now()
	if last, ok := g.unplacedLog.Load(rp.Name); ok && now.Sub(last.(time.Time)) < time.Hour {
		return
	}
	g.unplacedLog.Store(rp.Name, now)
	why := "its package URL names no distribution release; set the distribution of the repository that holds it"
	if p.Qualifiers.Map()["distro"] != "" {
		why = "its package URL names a release, but no version or a release without advisories"
	}
	g.opts.Logger.Warn("vulnerability gate cannot check a distribution package: "+why+" (served unchecked; "+
		"further ones in this repository are only counted, in stashyard_vuln_gate_unplaced_total, for an hour)",
		"repository", rp.Name, "path", a.Path, "purl", a.PURL)
}

// blockedBody is the 403 response for a blocked download.
type blockedBody struct {
	Error    string    `json:"error"`
	Decision *Decision `json:"vulnerabilities"`
}

// Guard checks a download and, if the policy blocks it, writes the 403 response and returns false. Failures and
// report-only verdicts are recorded in the event log. If the check itself fails, the download is refused: the gate
// fails closed.
func (g *Gate) Guard(w http.ResponseWriter, r *http.Request, rp *repo.Repository, a *artifact.Artifact) bool {
	d, err := g.Check(r.Context(), rp, a)
	if err != nil {
		g.opts.Logger.Error("vulnerability check failed; refusing the download", "repository", rp.Name, "path", a.Path, "err", err)
		CheckFailed(rp)
		httpx.JSON(w, http.StatusServiceUnavailable, httpx.ErrorBody{Error: "vulnerability check unavailable; try again"})
		return false
	}
	msg, blocked := g.Verdict(r, rp, a.Path, a.Digest, d)
	if !blocked {
		return true
	}
	w.Header().Set("X-Stashyard-Blocked", "vulnerability-policy")
	w.Header().Set("X-Stashyard-Blocked-Reason", ReasonHeader(msg))
	httpx.JSON(w, http.StatusForbidden, blockedBody{Error: msg, Decision: d})
	return false
}

// CheckFailed counts a download refused because its vulnerability check could not be made.
func CheckFailed(rp *repo.Repository) { metrics.VulnDecisions.WithLabelValues(rp.Name, "error").Inc() }

// Verdict records a failed decision in the event log and reports whether the download is refused, with the
// message to show the client: the findings, a link to the details and how to request an exception. Formats with
// their own error bodies (the registry API) use it in place of Guard.
func (g *Gate) Verdict(r *http.Request, rp *repo.Repository, path, digest string, d *Decision) (string, bool) {
	if d == nil { // the gate is off for the repository, or there is nothing to check
		return "", false
	}
	if !d.Failed {
		metrics.VulnDecisions.WithLabelValues(rp.Name, "allowed").Inc()
		return "", false
	}
	if r.Method != http.MethodHead { // a HEAD downloads nothing; recording it would only grow the event log
		g.record(r, d, digest)
	}
	if !d.Blocked {
		metrics.VulnDecisions.WithLabelValues(rp.Name, "reported").Inc()
		return "", false
	}
	metrics.VulnDecisions.WithLabelValues(rp.Name, "blocked").Inc()
	details, request := "", ""
	if g.opts.PublicURL != "" {
		// The portal's artifact page, which shows the scan results and links to an exception request.
		details = g.opts.PublicURL + "/ui/repositories/" + url.PathEscape(rp.Name) + "/artifact?path=" + url.QueryEscape(path)
		request = g.opts.PublicURL + "/ui/security/requests?" + d.RequestQuery(digest).Encode()
	}
	return d.Message(details, request), true
}

// record logs a failed check in vuln_events, in the background.
func (g *Gate) record(r *http.Request, d *Decision, digest string) {
	actor, ip := "", ""
	if g.opts.Actor != nil {
		actor, ip = g.opts.Actor(r)
	}
	outcome := "reported"
	if d.Blocked {
		outcome = "blocked"
	}
	var advisories, rules []string
	sev := ""
	for _, f := range d.Findings {
		if f.Counted {
			advisories = append(advisories, f.ID)
			if sev == "" || severityRank(f.Severity) > severityRank(sev) {
				sev = f.Severity
			}
		}
	}
	for _, v := range d.Violations {
		if v.Exception == 0 {
			rules = append(rules, v.Rule)
		}
	}
	if d.hasMalicious() {
		rules = append(rules, RuleMalicious)
	}
	if sev == "" {
		sev = Unknown
	}
	purl := ""
	if d.Package != nil {
		purl = d.Package.PURL
	}
	// A blocked download changes nothing, so there is no transaction to join: the event is recorded after the
	// answer, in a transaction of its own that also queues its webhook deliveries (Blocked).
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := pgx.BeginFunc(ctx, g.store.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO vuln_events (repository, path, purl, outcome, severity,
				advisories, rules, actor, ip) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, d.Repository, d.Path, purl,
				outcome, sev, nonNil(advisories), nonNil(rules), actor, ip); err != nil {
				return err
			}
			if d.Blocked && g.opts.Blocked != nil {
				return g.opts.Blocked(ctx, tx, BlockedDownload{Repository: d.Repository, Path: d.Path, Digest: digest, PURL: purl,
					Severity: sev, Advisories: nonNil(advisories), Rules: nonNil(rules), Actor: actor})
			}
			return nil
		})
		if err != nil {
			g.opts.Logger.Warn("record vulnerability event", "err", err)
		}
	}()
	g.opts.Logger.Info("vulnerability policy "+outcome+" a download", "repository", d.Repository, "path", d.Path,
		"purl", purl, "advisories", advisories, "rules", rules, "actor", actor)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ReevaluateJobKind is the job that refreshes stored evaluations after advisories or artifacts change.
const ReevaluateJobKind = "vuln.reevaluate"

// Reevaluate records the current findings of every artifact whose evaluation is missing, older than the current
// advisory generation, or for a different package. It returns how many artifacts it evaluated and how many of
// them became vulnerable.
func (g *Gate) Reevaluate(ctx context.Context) (evaluated, newlyVulnerable int, err error) {
	gen, err := g.store.Generation(ctx)
	if err != nil {
		return 0, 0, err
	}
	var after int64
	for {
		rows, err := g.store.pool.Query(ctx, `SELECT a.id, a.purl, coalesce(v.max_severity, '') FROM artifacts a
			LEFT JOIN artifact_vulns v ON v.artifact_id = a.id
			WHERE a.purl IS NOT NULL AND a.id > $1 AND (v.artifact_id IS NULL OR v.generation < $2 OR v.purl <> a.purl)
			ORDER BY a.id LIMIT 500`, after, gen)
		if err != nil {
			return evaluated, newlyVulnerable, err
		}
		type item struct {
			id         int64
			purl, prev string
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.purl, &it.prev); err != nil {
				rows.Close()
				return evaluated, newlyVulnerable, err
			}
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return evaluated, newlyVulnerable, err
		}
		if len(items) == 0 {
			return evaluated, newlyVulnerable, nil
		}
		for _, it := range items {
			after = it.id
			var findings []Finding
			if pkg, err := ParsePURL(it.purl); err == nil {
				if findings, err = g.Findings(ctx, pkg); err != nil {
					return evaluated, newlyVulnerable, err
				}
			}
			if findings == nil {
				findings = []Finding{}
			}
			data, err := json.Marshal(findings)
			if err != nil {
				return evaluated, newlyVulnerable, err
			}
			sev := maxSeverity(findings)
			if _, err := g.store.pool.Exec(ctx, `INSERT INTO artifact_vulns (artifact_id, purl, generation, max_severity,
				findings, evaluated_at) VALUES ($1, $2, $3, $4, $5, now()) ON CONFLICT (artifact_id) DO UPDATE SET
				purl = excluded.purl, generation = excluded.generation, max_severity = excluded.max_severity,
				findings = excluded.findings, evaluated_at = now()`, it.id, it.purl, gen, sev, data); err != nil {
				return evaluated, newlyVulnerable, err
			}
			evaluated++
			if sev != "" && it.prev == "" {
				newlyVulnerable++
			}
		}
	}
}

// ReasonHeader shortens a refusal message to one printable line for the X-Stashyard-Blocked-Reason header, for
// clients that show headers but not the response body.
func ReasonHeader(msg string) string {
	b := make([]byte, 0, min(len(msg), 300))
	for i := 0; i < len(msg) && len(b) < 300; i++ {
		c := msg[i]
		if c < 0x20 || c > 0x7e {
			c = ' '
		}
		b = append(b, c)
	}
	return string(b)
}
