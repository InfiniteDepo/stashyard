// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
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

// reportPage is how many rows a streamed report reads at a time: its memory is one page, whatever the size of the
// repository.
const reportPage = 1000

// reportRows reads the report rows of a repository a page at a time, in path order.
type reportRows struct {
	g     *Gate
	ctx   context.Context
	rp    *repo.Repository
	f     ReportFilter
	page  []ReportRow // read, not yet passed on
	after string
	done  bool // page is the last
}

// reportRows reads the first page of rp's report rows that f selects, so that the caller can tell whether there
// are any before it writes anything.
func (g *Gate) reportRows(ctx context.Context, rp *repo.Repository, f ReportFilter) (*reportRows, error) {
	r := &reportRows{g: g, ctx: ctx, rp: rp, f: f}
	return r, r.read()
}

func (r *reportRows) read() error {
	page, err := r.g.Report(r.ctx, r.rp, r.after, reportPage, r.f)
	if err != nil {
		return err
	}
	r.page, r.done = page, len(page) < reportPage
	if len(page) > 0 {
		r.after = page[len(page)-1].Path
	}
	return nil
}

// empty reports whether there are no rows at all (before each).
func (r *reportRows) empty() bool { return len(r.page) == 0 }

// each calls fn with every row.
func (r *reportRows) each(fn func(*ReportRow) error) error {
	for {
		for i := range r.page {
			if err := fn(&r.page[i]); err != nil {
				return err
			}
		}
		r.page = nil
		if r.done {
			return nil
		}
		if err := r.read(); err != nil {
			return err
		}
	}
}

// WriteReport writes the CSV report of rp's artifacts with package coordinates that f selects, one line per finding
// (or per artifact without findings), as it reads them: a page of rows at a time, whatever the size of the
// repository. An error may come after part of the report is written.
func (g *Gate) WriteReport(ctx context.Context, w io.Writer, rp *repo.Repository, f ReportFilter) error {
	rows, err := g.reportRows(ctx, rp, f)
	if err != nil {
		return err
	}
	return writeReportCSV(w, rows.each)
}

// rowSource calls fn with each report row in turn, until fn returns an error.
type rowSource func(fn func(*ReportRow) error) error

// writeReportCSV writes the CSV report of the rows each yields.
func writeReportCSV(w io.Writer, each rowSource) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"path", "purl", "status", "advisory", "aliases", "severity", "fixed", "counted", "exception", "summary", "malicious"}); err != nil {
		return err
	}
	err := each(func(r *ReportRow) error {
		if len(r.Findings) == 0 {
			return cw.Write(defuse([]string{r.Path, r.PURL, r.Status, "", "", "", "", "", "", "", ""}))
		}
		for i, f := range r.Findings {
			exc := ""
			if f.Exception != 0 {
				exc = fmt.Sprint(f.Exception)
			}
			if err := cw.Write(defuse([]string{r.Path, r.PURL, r.Status, f.ID, strings.Join(f.Aliases, " "), f.Severity,
				strings.Join(f.Fixed, " "), fmt.Sprint(f.Counted), exc, f.Summary, maliciousCell(&r.Findings[i])})); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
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

// EventSummary counts events per hour or day since a time. Buckets are UTC hours and days, whatever the database
// session's time zone.
func (s *Store) EventSummary(ctx context.Context, repository, interval string, since time.Time) ([]Bucket, error) {
	if interval != "hour" && interval != "day" {
		return nil, invalid("interval must be hour or day")
	}
	rows, err := s.pool.Query(ctx, `SELECT date_trunc($1, at, 'UTC') AS b, count(*) FILTER (WHERE outcome = 'blocked'),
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
