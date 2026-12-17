// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

// Topic is the notify topic published when advisories or exceptions change.
const Topic = "vuln"

// Advisory is a stored vulnerability record.
type Advisory struct {
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Severity  string     `json:"severity"`
	Score     float64    `json:"score,omitempty"`
	Published *time.Time `json:"published,omitempty"`
	Modified  time.Time  `json:"modified"`
	Refs      []string   `json:"references"`
	Affected  []Affected `json:"affected,omitempty"`
	// Malicious is true for a known malicious package report (MAL-*), or an advisory that is an alias of one.
	Malicious bool `json:"malicious,omitempty"`
	// Source is the database the advisory was imported from: SourceOSV or SourceTrivy.
	Source string `json:"source"`
	// Attributions name the advisory's publishers, with links, as their terms ask (docs/vulnerabilities.md).
	Attributions []Attribution `json:"attributions"`
}

// Advisory sources.
const (
	SourceOSV   = "osv"
	SourceTrivy = "trivy"
)

// Attribution names where advisory data comes from, with a link.
type Attribution struct {
	// Source is the database Stashyard imported it from: SourceOSV or SourceTrivy.
	Source string `json:"source"`
	// Name is the data's publisher: "OSV", or the Trivy DB's data source, e.g. "Red Hat OVAL v2".
	Name string `json:"name"`
	// URL is the advisory at its publisher, or the publisher's data.
	URL string `json:"url"`
}

// trivyIDPrefix namespaces the Trivy DB's advisories in vuln_advisories, whose ids OSV's share (CVE-*): the table
// stays keyed by id alone, as nodes of earlier versions expect during a rolling upgrade, and the Trivy DB's record
// of a CVE carries the CVE id as its alias, so those nodes merge it with OSV's into one finding.
const trivyIDPrefix = "trivy:"

// fromStored sets the source of an advisory read from vuln_advisories, and strips the Trivy DB's namespace from its
// id.
func (a *Advisory) fromStored() {
	a.Source = SourceOSV
	if id, ok := strings.CutPrefix(a.ID, trivyIDPrefix); ok {
		a.Source, a.ID = SourceTrivy, id
		a.Aliases = slices.DeleteFunc(a.Aliases, func(s string) bool { return s == id })
	}
}

// osvAttribution links an OSV advisory to its page on osv.dev.
func osvAttribution(id string) Attribution {
	return Attribution{Source: SourceOSV, Name: "OSV", URL: "https://osv.dev/vulnerability/" + url.PathEscape(id)}
}

// attributions returns the attributions of an advisory with the given affected entries: OSV's page, or the Trivy
// DB data sources the entries name.
func (a *Advisory) attributions(affected []Affected) []Attribution {
	if a.Source != SourceTrivy {
		return []Attribution{osvAttribution(a.ID)}
	}
	out := []Attribution{}
	for _, af := range affected {
		if af.Attribution != nil && !slices.Contains(out, *af.Attribution) {
			out = append(out, *af.Attribution)
		}
	}
	return out
}

// Store reads and writes advisories.
type Store struct {
	pool  *pgxpool.Pool
	trivy trivyConfig
}

// NewStore returns a Store.
func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Generation returns the current advisory generation; it increases with every change.
func (s *Store) Generation(ctx context.Context) (int64, error) {
	var g int64
	err := s.pool.QueryRow(ctx, "SELECT generation FROM vuln_state").Scan(&g)
	return g, err
}

// candidate is an affected entry with its advisory, as matching needs them.
type candidate struct {
	adv Advisory
	aff Affected
	// version, if set, is the version to match aff against instead of the package's: a source package's version.
	version string
	// arch is the package's architecture, if its package URL names one: entries for other architectures
	// (Affected.Arches) are skipped.
	arch string
}

// candidates returns every affected entry naming the package in its ecosystem (or a release of it).
func (s *Store) candidates(ctx context.Context, eco, name string) ([]candidate, error) {
	rows, err := s.pool.Query(ctx, `SELECT a.id, a.aliases, a.summary, a.severity, a.score, a.published, a.modified,
		a.refs, f.data FROM vuln_affected f JOIN vuln_advisories a ON a.id = f.advisory_id
		WHERE f.name = $1 AND (f.ecosystem = $2 OR starts_with(f.ecosystem, $2 || ':'))`, name, eco)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []candidate
	for rows.Next() {
		var c candidate
		var score float32
		var data []byte
		if err := rows.Scan(&c.adv.ID, &c.adv.Aliases, &c.adv.Summary, &c.adv.Severity, &score, &c.adv.Published,
			&c.adv.Modified, &c.adv.Refs, &data); err != nil {
			return nil, err
		}
		c.adv.fromStored()
		c.adv.Score = float64(score)
		if err := json.Unmarshal(data, &c.aff); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetAdvisory returns one advisory by id or alias, with its affected packages: the record named by id first, OSV's
// before the Trivy DB's (source names which).
func (s *Store) GetAdvisory(ctx context.Context, id string) (*Advisory, error) {
	var a Advisory
	var score float32
	err := s.pool.QueryRow(ctx, `SELECT id, aliases, summary, severity, score, published, modified, refs
		FROM vuln_advisories WHERE id = $1 OR $1 = ANY(aliases)
		ORDER BY id = $1 DESC, id = 'trivy:' || $1 DESC, starts_with(id, 'trivy:') LIMIT 1`, id).
		Scan(&a.ID, &a.Aliases, &a.Summary, &a.Severity, &score, &a.Published, &a.Modified, &a.Refs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: advisory %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	a.Score = float64(score)
	a.Malicious = isMaliciousID(a.ID) || slices.ContainsFunc(a.Aliases, isMaliciousID)
	rows, err := s.pool.Query(ctx, "SELECT data FROM vuln_affected WHERE advisory_id = $1 ORDER BY ecosystem, name", a.ID)
	a.fromStored()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	a.Affected = []Affected{}
	for rows.Next() {
		var data []byte
		var af Affected
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &af); err != nil {
			return nil, err
		}
		a.Affected = append(a.Affected, af)
	}
	a.Attributions = a.attributions(a.Affected)
	return &a, rows.Err()
}

// Feed is the state of one advisory feed.
type Feed struct {
	Name        string     `json:"name"`
	Advisories  int        `json:"advisories"`
	RefreshedAt *time.Time `json:"refreshedAt,omitempty"`
	CheckedAt   *time.Time `json:"checkedAt,omitempty"`
	Error       string     `json:"error,omitempty"`
	etag        string
}

// Feeds lists the state of every feed that was ever refreshed.
func (s *Store) Feeds(ctx context.Context) ([]Feed, error) {
	rows, err := s.pool.Query(ctx, "SELECT feed, advisories, refreshed_at, checked_at, error, etag FROM vuln_feeds ORDER BY feed")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Feed{}
	for rows.Next() {
		var f Feed
		if err := rows.Scan(&f.Name, &f.Advisories, &f.RefreshedAt, &f.CheckedAt, &f.Error, &f.etag); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) feedETag(ctx context.Context, feed string) (string, error) {
	var etag string
	err := s.pool.QueryRow(ctx, "SELECT etag FROM vuln_feeds WHERE feed = $1", feed).Scan(&etag)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return etag, err
}

// feedChecked records a check that found nothing new, or failed.
func (s *Store) feedChecked(ctx context.Context, feed string, checkErr error) error {
	msg := ""
	if checkErr != nil {
		msg = checkErr.Error()
	}
	// A transaction, so that under the feeds' lock (WithLock's context) the write is fenced.
	return db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO vuln_feeds (feed, checked_at, error) VALUES ($1, now(), $2)
			ON CONFLICT (feed) DO UPDATE SET checked_at = now(), error = excluded.error`, feed, msg)
		return err
	})
}

// Hardening caps for an OSV export zip: its entries, and what all of them unpack to together (each record is read
// within 64 MiB too). Entries of a zip can share their compressed data, so the total is capped, not only each one.
// The largest exports hold a few hundred thousand records, a few GiB unpacked.
var (
	maxOSVEntries        = 1_000_000
	maxOSVUnpacked int64 = 16 << 30
)

// ErrInvalidFeed means an import file is not an OSV export.
var ErrInvalidFeed = fmt.Errorf("invalid OSV export: %w", httpx.ErrBadRequest)

// ImportZip replaces everything the feed provided with the advisories in an OSV export zip (<ecosystem>/all.zip),
// in one transaction, and returns the number of advisories. Only entries of the feed's ecosystem are kept.
// Readers see the old or the new data, never a mix.
func (s *Store) ImportZip(ctx context.Context, feed string, r io.ReaderAt, size int64, etag string) (int, error) {
	zr, err := unpack.OpenZip(r, size, maxOSVEntries)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidFeed, err)
	}
	// db.Tx: fenced under the feeds' lock, and run again if a failover interrupts it before its commit.
	var src *osvSource
	err = db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		src = &osvSource{feed: feed, files: zr.File, left: maxOSVUnpacked}
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE osv_in (id text, aliases text[], summary text, severity text,
			score real, published timestamptz, modified timestamptz, refs text[], ecosystem text, name text,
			data jsonb) ON COMMIT DROP`); err != nil {
			return err
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"osv_in"}, []string{"id", "aliases", "summary", "severity",
			"score", "published", "modified", "refs", "ecosystem", "name", "data"}, src); err != nil {
			if src.err != nil {
				return src.err // the export's fault, which COPY reports only as text
			}
			return err
		}
		if src.parsed == 0 && len(zr.File) > 0 {
			return fmt.Errorf("%w: no OSV records in %d files", ErrInvalidFeed, len(zr.File))
		}
		if src.parsed > 0 && len(src.ids) == 0 {
			// Most likely another ecosystem's export: importing it would empty this feed.
			return fmt.Errorf("%w: none of the %d OSV records affect %s packages", ErrInvalidFeed, src.parsed, feed)
		}
		stmts := []string{
			`INSERT INTO vuln_advisories (id, aliases, summary, severity, score, published, modified, refs)
				SELECT DISTINCT ON (id) id, aliases, summary, severity, score, published, modified, refs FROM osv_in
				ON CONFLICT (id) DO UPDATE SET aliases = excluded.aliases, summary = excluded.summary,
				severity = excluded.severity, score = excluded.score, published = excluded.published,
				modified = excluded.modified, refs = excluded.refs`,
			`DELETE FROM vuln_affected WHERE feed = $1`,
			`INSERT INTO vuln_affected (feed, advisory_id, ecosystem, name, data)
				SELECT $1, id, ecosystem, name, data FROM osv_in`,
			`DELETE FROM vuln_advisories a WHERE NOT EXISTS (SELECT 1 FROM vuln_affected f WHERE f.advisory_id = a.id)`,
		}
		for _, q := range stmts {
			var args []any
			if strings.Contains(q, "$1") {
				args = []any{feed}
			}
			if _, err := tx.Exec(ctx, q, args...); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO vuln_feeds (feed, etag, advisories, refreshed_at, checked_at, error)
			VALUES ($1, $2, $3, now(), now(), '') ON CONFLICT (feed) DO UPDATE SET etag = excluded.etag,
			advisories = excluded.advisories, refreshed_at = now(), checked_at = now(), error = ''`,
			feed, etag, len(src.ids)); err != nil {
			return err
		}
		return s.bump(ctx, tx)
	})
	if err != nil {
		return 0, err
	}
	return len(src.ids), nil
}

// bump increases the generation and tells every node to drop cached matches once tx commits.
func (s *Store) bump(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "UPDATE vuln_state SET generation = generation + 1"); err != nil {
		return err
	}
	return notify.Publish(ctx, tx, Topic, "advisories")
}

// osvSource streams rows from the zip's OSV records into COPY, one row per affected package of the feed.
type osvSource struct {
	feed   string
	files  []*zip.File
	next   int
	queue  [][]any
	row    []any
	err    error
	parsed int
	ids    map[string]bool
	left   int64 // bytes the remaining records may unpack to
}

func (o *osvSource) Next() bool {
	for len(o.queue) == 0 {
		if o.err != nil || o.next >= len(o.files) {
			return false
		}
		f := o.files[o.next]
		o.next++
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		o.queue, o.err = o.rows(f)
	}
	o.row, o.queue = o.queue[0], o.queue[1:]
	return true
}

func (o *osvSource) Values() ([]any, error) { return o.row, nil }
func (o *osvSource) Err() error             { return o.err }

func (o *osvSource) rows(f *zip.File) ([][]any, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidFeed, f.Name, err)
	}
	defer func() { _ = rc.Close() }()
	var rec osvRecord
	cr := unpack.NewReader(rc, o.left)
	err = json.NewDecoder(io.LimitReader(cr, 64<<20)).Decode(&rec)
	o.left = cr.Remaining()
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidFeed, f.Name, err)
	}
	if rec.ID == "" || strings.HasPrefix(rec.ID, trivyIDPrefix) {
		return nil, nil // no id, or one in the Trivy DB's namespace
	}
	o.parsed++
	if rec.Withdrawn != nil {
		return nil, nil
	}
	if o.ids == nil {
		o.ids = map[string]bool{}
	}
	severity, score := recordSeverity(rec.Severity, rec.DatabaseSpecific)
	// Only true aliases: "upstream" lists related issues (a distro advisory bundling several CVEs), and merging on
	// it would fold distinct vulnerabilities into one finding.
	aliases := slices.Clone(rec.Aliases)
	slices.Sort(aliases)
	aliases = nonNil(slices.DeleteFunc(slices.Compact(aliases), func(a string) bool { return a == rec.ID }))
	refs := make([]string, 0, len(rec.References))
	for _, r := range rec.References {
		if (r.Type == "ADVISORY" || r.Type == "WEB" || r.Type == "REPORT") && len(refs) < 10 &&
			(strings.HasPrefix(r.URL, "https://") || strings.HasPrefix(r.URL, "http://")) {
			refs = append(refs, r.URL)
		}
	}
	summary := rec.Summary
	if summary == "" {
		summary, _, _ = strings.Cut(strings.TrimSpace(rec.Details), "\n")
	}
	summary = clip(summary, 500)
	var out [][]any
	for _, a := range rec.Affected {
		eco := a.Package.Ecosystem
		if baseEcosystem(eco) != baseEcosystem(o.feed) || a.Package.Name == "" {
			continue
		}
		af := Affected{Ecosystem: eco, Name: NormalizeName(eco, a.Package.Name), Versions: a.Versions}
		for _, r := range a.Ranges {
			if r.Type == "SEMVER" || r.Type == "ECOSYSTEM" {
				af.Ranges = append(af.Ranges, r)
			}
		}
		if len(af.Ranges) == 0 && len(af.Versions) == 0 {
			continue
		}
		if l, _ := recordSeverity(a.Severity, a.EcosystemSpecific); l != Unknown && len(a.Severity)+len(a.EcosystemSpecific) > 0 {
			af.Severity = l
		}
		data, err := json.Marshal(af)
		if err != nil {
			return nil, err
		}
		o.ids[rec.ID] = true
		out = append(out, []any{rec.ID, aliases, summary, severity, float32(score), rec.Published, rec.Modified,
			refs, af.Ecosystem, af.Name, data})
	}
	return out, nil
}

// clip shortens s to at most n bytes without splitting a UTF-8 character (PostgreSQL refuses invalid text), and
// drops NUL characters, which PostgreSQL text cannot hold either.
func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}
