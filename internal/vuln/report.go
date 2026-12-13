// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Artifact statuses in reports.
const (
	StatusClean    = "clean"    // no known vulnerability counts against the policy
	StatusFailed   = "failed"   // something counts against the policy (blocked in block mode)
	StatusExcepted = "excepted" // counted vulnerabilities are all accepted by exceptions
	StatusPending  = "pending"  // not evaluated yet
)

// ReportRow is one artifact in a repository report.
type ReportRow struct {
	Path        string      `json:"path"`
	PURL        string      `json:"purl"`
	Digest      string      `json:"digest"`
	Status      string      `json:"status"`
	MaxSeverity string      `json:"maxSeverity,omitempty"`
	Findings    []Evaluated `json:"findings"`
	Violations  []Violation `json:"violations"`
	EvaluatedAt *time.Time  `json:"evaluatedAt,omitempty"`
}

// ReportFilter selects the artifacts of a report or SBOM.
type ReportFilter struct {
	// FailedOnly lists only artifacts failing the policy.
	FailedOnly bool
	// Package is a package URL: without a version, every version of the package; with one, that version (with any
	// qualifiers, such as a Maven classifier).
	Package string
	// Path is one artifact's path.
	Path string
	// Readable, if set, keeps only the artifacts whose path it accepts: the caller's path-limited read permission.
	Readable func(path string) bool
}

// packagePatterns returns the exact purl and LIKE pattern that select f.Package ("" and "" for any package).
func (f ReportFilter) packagePatterns() (exact, like string) {
	p := strings.TrimSpace(f.Package)
	if p == "" {
		return "", ""
	}
	// A scoped npm name may be written with a bare @; stored purls encode it.
	p = strings.ReplaceAll(p, "/@", "/%40")
	esc := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
	if strings.Contains(p[strings.LastIndex(p, "/")+1:], "@") {
		return p, esc.Replace(p) + "?%"
	}
	return "", esc.Replace(p) + "@%"
}

// Report lists artifacts with package coordinates in rp (path order, after `after`) that f selects, with their
// stored findings judged by rp's current policy and exceptions.
func (g *Gate) Report(ctx context.Context, rp *repo.Repository, after string, limit int, f ReportFilter) ([]ReportRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	exact, like := f.packagePatterns()
	excs, err := g.exceptions(ctx)
	if err != nil {
		return nil, err
	}
	pol := g.Policy(rp)
	out := []ReportRow{}
	for len(out) < limit {
		rows, err := g.store.pool.Query(ctx, "SELECT "+artifact.ColumnsOf("a.")+`, v.findings, v.evaluated_at
			FROM artifacts a LEFT JOIN artifact_vulns v ON v.artifact_id = a.id AND v.purl = a.purl
			WHERE a.repository_id = $1 AND a.purl IS NOT NULL AND a.path > $2
			AND ($4 = '' OR a.path = $4) AND ($6 = '' OR a.purl = $5 OR a.purl LIKE $6)
			ORDER BY a.path LIMIT $3`,
			rp.ID, after, limit, f.Path, exact, like)
		if err != nil {
			return nil, err
		}
		// The page is read and its rows closed before any filtering: Readable may need a connection of its own
		// (a permission policy reload), and asking the pool for one while holding this query's can deadlock it.
		type scanned struct {
			a        *artifact.Artifact
			findings []byte
			at       *time.Time
		}
		var page []scanned
		for rows.Next() {
			var sc scanned
			if sc.a, err = artifact.ScanWith(rows, &sc.findings, &sc.at); err != nil {
				break
			}
			page = append(page, sc)
		}
		rows.Close()
		if err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, sc := range page {
			a := sc.a
			after = a.Path
			if f.Readable != nil && !f.Readable(a.Path) {
				continue
			}
			row := ReportRow{Path: a.Path, PURL: a.PURL, Digest: a.Digest, Status: StatusPending, EvaluatedAt: sc.at,
				Findings: []Evaluated{}, Violations: []Violation{}}
			if sc.findings != nil {
				var fs []Finding
				if err := json.Unmarshal(sc.findings, &fs); err != nil {
					return nil, err
				}
				d := evaluate(pol, SubjectOf(rp, a), fs, excs, g.now())
				row.Findings, row.Violations, row.MaxSeverity = d.Findings, d.Violations, maxSeverity(fs)
				row.Status = statusOf(d)
			}
			if f.FailedOnly && row.Status != StatusFailed {
				continue
			}
			out = append(out, row)
			if len(out) == limit {
				break
			}
		}
		n := len(page)
		if n < limit {
			break
		}
	}
	return out, nil
}

func statusOf(d *Decision) string {
	if d.Failed {
		return StatusFailed
	}
	for _, f := range d.Findings {
		if f.Exception != 0 {
			return StatusExcepted
		}
	}
	for _, v := range d.Violations {
		if v.Exception != 0 {
			return StatusExcepted
		}
	}
	return StatusClean
}

// WriteReportCSV writes one line per finding (or per artifact without findings).
func WriteReportCSV(w io.Writer, rows []ReportRow) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"path", "purl", "status", "advisory", "aliases", "severity", "fixed", "counted", "exception", "summary"})
	for _, r := range rows {
		if len(r.Findings) == 0 {
			_ = cw.Write(defuse([]string{r.Path, r.PURL, r.Status, "", "", "", "", "", "", ""}))
		}
		for _, f := range r.Findings {
			exc := ""
			if f.Exception != 0 {
				exc = fmt.Sprint(f.Exception)
			}
			_ = cw.Write(defuse([]string{r.Path, r.PURL, r.Status, f.ID, strings.Join(f.Aliases, " "), f.Severity,
				strings.Join(f.Fixed, " "), fmt.Sprint(f.Counted), exc, f.Summary}))
		}
	}
	cw.Flush()
	return cw.Error()
}

// defuse keeps spreadsheet applications from evaluating cells as formulas.
func defuse(cells []string) []string {
	for i, c := range cells {
		if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
			cells[i] = "'" + c
		}
	}
	return cells
}

// SBOM formats.
const (
	CycloneDX = "cyclonedx"
	SPDX      = "spdx"
)

// ErrNoMatch means a filtered SBOM selects no artifact.
var ErrNoMatch = fmt.Errorf("%w: no artifact with package coordinates matches", ErrNotFound)

// WriteSBOM writes a software bill of materials of rp's artifacts with package coordinates that f selects (a
// package, one version of it, or one artifact): CycloneDX 1.6 JSON (with known vulnerabilities) or SPDX 2.3 JSON.
func (g *Gate) WriteSBOM(ctx context.Context, w io.Writer, rp *repo.Repository, format string, f ReportFilter) error {
	if format != CycloneDX && format != SPDX {
		return invalid("format must be cyclonedx or spdx")
	}
	f.FailedOnly = false
	rows, err := g.ReportAll(ctx, rp, f)
	if err != nil {
		return err
	}
	filtered := f.Package != "" || f.Path != ""
	if filtered && len(rows) == 0 {
		return ErrNoMatch
	}
	subject := ""
	if filtered {
		subject = strings.TrimSpace(f.Package)
		if f.Path != "" {
			subject = f.Path
		}
	}
	now := g.now().UTC().Format(time.RFC3339)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	switch format {
	case CycloneDX:
		return enc.Encode(cycloneDX(rp, subject, rows, now))
	}
	return enc.Encode(spdxDoc(rp, subject, rows, now))
}

// MaxReportRows caps whole-repository reports (CSV and SBOMs), which are built in memory.
const MaxReportRows = 100_000

// ErrTooManyRows means a whole-repository report would exceed MaxReportRows.
var ErrTooManyRows = fmt.Errorf("%w: too many results for one report (more than %d artifacts); use the paged JSON report",
	httpx.ErrBadRequest, MaxReportRows)

// ReportAll returns every report row of the repository, or ErrTooManyRows past MaxReportRows.
func (g *Gate) ReportAll(ctx context.Context, rp *repo.Repository, f ReportFilter) ([]ReportRow, error) {
	var rows []ReportRow
	after := ""
	for {
		page, err := g.Report(ctx, rp, after, 1000, f)
		if err != nil {
			return nil, err
		}
		rows = append(rows, page...)
		if len(rows) > MaxReportRows {
			return nil, ErrTooManyRows
		}
		if len(page) < 1000 {
			return rows, nil
		}
		after = page[len(page)-1].Path
	}
}

// cycloneDX builds a CycloneDX document of rows; subject names the package or artifact of a filtered SBOM ("" for
// the whole repository).
func cycloneDX(rp *repo.Repository, subject string, rows []ReportRow, now string) map[string]any {
	type ref struct {
		Ref string `json:"ref"`
	}
	components := []map[string]any{}
	vulns := map[string]map[string]any{}
	var order []string
	for _, r := range rows {
		c := map[string]any{"type": "library", "bom-ref": r.PURL, "purl": r.PURL,
			"hashes": []map[string]string{{"alg": "SHA-256", "content": strings.TrimPrefix(r.Digest, "sha256:")}}}
		if pkg, err := ParsePURL(r.PURL); err == nil {
			c["name"], c["version"] = pkg.Name, pkg.Version
		} else {
			c["name"] = r.Path
		}
		components = append(components, c)
		for _, f := range r.Findings {
			v, ok := vulns[f.ID]
			if !ok {
				v = map[string]any{"id": f.ID, "description": f.Summary,
					"ratings": []map[string]any{{"severity": f.Severity, "score": f.Score}}, "affects": []ref{}}
				if len(f.Aliases) > 0 {
					refs := []map[string]string{}
					for _, a := range f.Aliases {
						refs = append(refs, map[string]string{"id": a})
					}
					v["references"] = refs
				}
				if len(f.Fixed) > 0 {
					v["recommendation"] = "Upgrade to " + strings.Join(f.Fixed, " or ")
				}
				vulns[f.ID] = v
				order = append(order, f.ID)
			}
			v["affects"] = append(v["affects"].([]ref), ref{Ref: r.PURL})
		}
	}
	vs := make([]map[string]any, 0, len(order))
	for _, id := range order {
		vs = append(vs, vulns[id])
	}
	return map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{
			"timestamp": now,
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "stashyard", "version": buildinfo.Version}}},
			"component": sbomComponent(rp, subject),
		},
		"components": components, "vulnerabilities": vs,
	}
}

// sbomComponent is the CycloneDX metadata component: the repository, or the package or artifact in it.
func sbomComponent(rp *repo.Repository, subject string) map[string]string {
	if subject == "" {
		return map[string]string{"type": "application", "name": rp.Name, "bom-ref": "repository:" + rp.Name}
	}
	c := map[string]string{"type": "library", "name": subject, "bom-ref": "repository:" + rp.Name + ":" + subject}
	if pkg, err := ParsePURL(subject); err == nil {
		c["name"], c["purl"] = pkg.Name, subject
		if pkg.Version != "" {
			c["version"] = pkg.Version
		}
	} else if pkg, err := ParsePURL(subject + "@0"); err == nil {
		c["name"], c["purl"] = pkg.Name, subject // a package without a version: every version of it
	}
	return c
}

func spdxDoc(rp *repo.Repository, subject string, rows []ReportRow, now string) map[string]any {
	pkgs := []map[string]any{}
	rels := []map[string]string{}
	for i, r := range rows {
		id := fmt.Sprintf("SPDXRef-Package-%d", i+1)
		p := map[string]any{"SPDXID": id, "name": r.Path, "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
			"checksums":    []map[string]string{{"algorithm": "SHA256", "checksumValue": strings.TrimPrefix(r.Digest, "sha256:")}},
			"externalRefs": []map[string]string{{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": r.PURL}},
		}
		if pkg, err := ParsePURL(r.PURL); err == nil {
			p["name"], p["versionInfo"] = pkg.Name, pkg.Version
		}
		pkgs = append(pkgs, p)
		rels = append(rels, map[string]string{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": id})
	}
	name := "stashyard-repository-" + rp.Name
	if subject != "" {
		name += "-" + subject
	}
	return map[string]any{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name":              name,
		"documentNamespace": "https://stashyard.invalid/spdx/" + rp.Name + "/" + url.PathEscape(subject) + "/" + now,
		"creationInfo":      map[string]any{"created": now, "creators": []string{"Tool: stashyard-" + buildinfo.Version}},
		"packages":          pkgs, "relationships": rels,
	}
}

// Event is a blocked or reported download.
type Event struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	Repository string    `json:"repository"`
	Path       string    `json:"path"`
	PURL       string    `json:"purl,omitempty"`
	Outcome    string    `json:"outcome"`
	Severity   string    `json:"severity"`
	Advisories []string  `json:"advisories"`
	Rules      []string  `json:"rules"`
	Actor      string    `json:"actor,omitempty"`
	IP         string    `json:"ip,omitempty"`
}

// EventFilter selects events.
type EventFilter struct {
	Repository string
	Outcome    string
	Since      time.Time
	Before     int64
	Limit      int
}

// Events lists events, newest first.
func (s *Store) Events(ctx context.Context, f EventFilter) ([]Event, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT id, at, repository, path, purl, outcome, severity, advisories, rules, actor, ip
		FROM vuln_events WHERE ($1 = '' OR repository = $1) AND ($2 = '' OR outcome = $2) AND at >= $3
		AND ($4 = 0 OR id < $4) ORDER BY id DESC LIMIT $5`, f.Repository, f.Outcome, f.Since, f.Before, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.At, &e.Repository, &e.Path, &e.PURL, &e.Outcome, &e.Severity, &e.Advisories,
			&e.Rules, &e.Actor, &e.IP); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Bucket counts events in one time bucket, for the dashboard.
type Bucket struct {
	Start    time.Time `json:"start"`
	Blocked  int       `json:"blocked"`
	Reported int       `json:"reported"`
}

// EventSummary counts events per hour or day since a time.
func (s *Store) EventSummary(ctx context.Context, repository, interval string, since time.Time) ([]Bucket, error) {
	if interval != "hour" && interval != "day" {
		return nil, invalid("interval must be hour or day")
	}
	rows, err := s.pool.Query(ctx, `SELECT date_trunc($1, at) AS b, count(*) FILTER (WHERE outcome = 'blocked'),
		count(*) FILTER (WHERE outcome = 'reported') FROM vuln_events WHERE at >= $2 AND ($3 = '' OR repository = $3)
		GROUP BY b ORDER BY b`, interval, since, repository)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Bucket{}
	for rows.Next() {
		var b Bucket
		if err := rows.Scan(&b.Start, &b.Blocked, &b.Reported); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// PruneEvents deletes events older than age.
func (s *Store) PruneEvents(ctx context.Context, age time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM vuln_events WHERE at < now() - make_interval(secs => $1)`, age.Seconds())
	return tag.RowsAffected(), err
}

// WriteReport writes the CSV report of rp's artifacts with package coordinates that f selects.
func (g *Gate) WriteReport(ctx context.Context, w io.Writer, rp *repo.Repository, f ReportFilter) error {
	rows, err := g.ReportAll(ctx, rp, f)
	if err != nil {
		return err
	}
	return WriteReportCSV(w, rows)
}
