// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	bolt "go.etcd.io/bbolt"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// TrivyFeed is the Trivy DB's feed: its name in the feed list and in import requests (stashyard admin vuln import
// -feed Trivy).
const TrivyFeed = "Trivy"

// trivySchemaVersion is the Trivy DB schema the importer reads (metadata.json's Version).
const trivySchemaVersion = 2

// ErrInvalidTrivyDB means a file is not a Trivy DB the importer can read.
var ErrInvalidTrivyDB = fmt.Errorf("invalid Trivy DB: %w", ErrInvalidFeed)

// trivyFamily is a distribution whose Trivy DB buckets the importer converts into advisories of an OSV-style
// ecosystem, e.g. the bucket "amazon linux 2023" into "Amazon Linux:2023".
type trivyFamily struct {
	// Name is the family as vulnerabilities.trivyDB.distributions names it.
	Name string
	// prefix is the bucket name before the release; Red Hat has one bucket, "Red Hat", for every release.
	prefix  string
	release *regexp.Regexp
	// ecosystem is the ecosystem of the family's packages, before the release.
	ecosystem string
	// vendor is the Trivy DB source whose rating is the distribution vendor's own.
	vendor string
	// Default imports the family unless the configuration names the families.
	Default bool
}

// trivyFamilies are the distributions the importer reads. Trivy DB has no Fedora data (only RapidFort's rebuilds
// of Fedora images): see docs/vulnerabilities.md#trivy-db.
var trivyFamilies = []trivyFamily{
	{Name: "redhat", prefix: "Red Hat", ecosystem: "Red Hat", vendor: "redhat", Default: true},
	{Name: "amazon", prefix: "amazon linux ", release: regexp.MustCompile(`^\d+$`), ecosystem: "Amazon Linux", vendor: "amazon", Default: true},
	{Name: "sles", prefix: "SUSE Linux Enterprise ", release: regexp.MustCompile(`^\d+(\.\d+)?$`), ecosystem: "SUSE Linux Enterprise", vendor: "suse-cvrf", Default: true},
	{Name: "opensuse-leap", prefix: "openSUSE Leap ", release: regexp.MustCompile(`^\d+\.\d+$`), ecosystem: "openSUSE Leap", vendor: "suse-cvrf", Default: true},
	{Name: "rocky", prefix: "rocky ", release: regexp.MustCompile(`^\d+$`), ecosystem: "Rocky Linux", vendor: "rocky"},
	{Name: "alma", prefix: "alma ", release: regexp.MustCompile(`^\d+$`), ecosystem: "AlmaLinux", vendor: "alma"},
}

// TrivyDistributions lists the distributions the Trivy DB importer can read, as
// vulnerabilities.trivyDB.distributions names them, and DefaultTrivyDistributions those it reads by default.
func TrivyDistributions() []string {
	out := make([]string, len(trivyFamilies))
	for i, f := range trivyFamilies {
		out[i] = f.Name
	}
	return out
}

// DefaultTrivyDistributions are the distributions imported unless configured otherwise: those OSV has no feed for.
func DefaultTrivyDistributions() []string {
	var out []string
	for _, f := range trivyFamilies {
		if f.Default {
			out = append(out, f.Name)
		}
	}
	return out
}

// bucketRelease returns the release a bucket holds for the family, if it is one of the family's.
func (f trivyFamily) bucketRelease(bucket string) (string, bool) {
	if f.release == nil {
		return "", bucket == f.prefix
	}
	rel, ok := strings.CutPrefix(bucket, f.prefix)
	return rel, ok && f.release.MatchString(rel)
}

// Trivy DB severities (types.Severity): the index is the value stored.
var trivyLevels = []string{Unknown, Low, Medium, High, Critical}

func trivyLevel(n int) string {
	if n < 0 || n >= len(trivyLevels) {
		return Unknown
	}
	return trivyLevels[n]
}

// trivyStatusNotAffected is types.StatusNotAffected: an entry saying the package is not affected.
const trivyStatusNotAffected = 1

// trivyAdvisory is a package's advisory in a distribution bucket (types.Advisory), or Red Hat's per-CPE entries.
type trivyAdvisory struct {
	FixedVersion string
	Severity     int
	Status       int
	// Entries are Red Hat's (one per fixed version, with the CVEs it fixes and the CPEs, as indices, it applies
	// to), or Rocky Linux's and AlmaLinux's (one per fix, with the architectures it was published for; FixedVersion
	// above is then only the x86_64 or noarch one, or "0.0.0" when there is none).
	Entries []struct {
		FixedVersion string
		Status       int
		Arches       []string
		Affected     []int
		Cves         []struct {
			ID       string
			Severity int
		}
	}
}

// trivyVuln is a vulnerability's details in the "vulnerability" bucket (types.Vulnerability).
type trivyVuln struct {
	Title          string
	Description    string
	VendorSeverity map[string]int
	CVSS           map[string]struct {
		V3Score  float64
		V40Score float64
	}
	References       []string
	PublishedDate    *time.Time
	LastModifiedDate *time.Time
}

// trivyDataSource is a bucket's data source ("data-source" bucket).
type trivyDataSource struct {
	ID   string
	Name string
	URL  string
}

// trivySeverity applies the gate's rule (docs/vulnerabilities.md#severity) to a distribution package: the vendor's
// rating, from the package's advisory (own) or else the vulnerability's; without one, the highest of every other
// source's, NVD's first among equals. source names the rating's source.
func trivySeverity(vendor string, own int, v *trivyVuln) (level, source string, isVendor bool) {
	if own > 0 {
		return trivyLevel(own), vendor, true
	}
	if v == nil {
		return Unknown, "", false
	}
	if s := v.VendorSeverity[vendor]; s > 0 {
		return trivyLevel(s), vendor, true
	}
	level = Unknown
	for _, src := range slices.Sorted(func(yield func(string) bool) {
		for k := range v.VendorSeverity {
			if !yield(k) {
				return
			}
		}
	}) {
		l := trivyLevel(v.VendorSeverity[src])
		if r := severityRank(l) - severityRank(level); r > 0 || (r == 0 && l != Unknown && src == "nvd") {
			level, source = l, src
		}
	}
	return level, source, false
}

// trivyRow is one affected entry the walk emits.
type trivyRow struct {
	id  string
	aff Affected
}

// trivyMeta is the Trivy DB's metadata.json.
type trivyMeta struct {
	Version   int
	UpdatedAt time.Time
}

// trivyWalk reads the buckets of families from a Trivy DB file and emits an affected entry per package, release and
// vulnerability. It returns the vulnerability details of every id it emitted. bbolt trusts its file: a corrupt one
// panics, or faults reading the memory map (a truncated file), so both become ErrInvalidTrivyDB here, on the
// goroutine that reads it.
func trivyWalk(ctx context.Context, path string, families []trivyFamily, emit func(trivyRow) error) (vulns map[string]*trivyVuln, err error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			vulns, err = nil, fmt.Errorf("%w: %v", ErrInvalidTrivyDB, r)
		}
	}()
	bdb, err := bolt.Open(path, 0o400, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTrivyDB, err)
	}
	defer func() { _ = bdb.Close() }()
	vulns = map[string]*trivyVuln{}
	err = bdb.View(func(tx *bolt.Tx) error {
		vb := tx.Bucket([]byte("vulnerability"))
		if vb == nil {
			return fmt.Errorf("%w: no vulnerability bucket", ErrInvalidTrivyDB)
		}
		vuln := func(id string) *trivyVuln {
			if v, ok := vulns[id]; ok {
				return v
			}
			var v *trivyVuln
			if raw := vb.Get([]byte(id)); raw != nil {
				v = &trivyVuln{}
				if json.Unmarshal(raw, v) != nil {
					v = nil
				}
			}
			vulns[id] = v
			return v
		}
		sources := map[string]trivyDataSource{}
		if b := tx.Bucket([]byte("data-source")); b != nil {
			_ = b.ForEach(func(k, v []byte) error {
				var ds trivyDataSource
				if json.Unmarshal(v, &ds) == nil {
					sources[string(k)] = ds
				}
				return nil
			})
		}
		rhel := redHatReleases(tx)
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			bucket := string(name)
			for _, f := range families {
				rel, ok := f.bucketRelease(bucket)
				if !ok {
					continue
				}
				w := trivyBucketWalk{family: f, release: rel, source: sources[bucket], rhel: rhel, vuln: vuln, emit: emit}
				if err := w.walk(ctx, b); err != nil {
					return fmt.Errorf("bucket %s: %w", bucket, err)
				}
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	for id, v := range vulns {
		if v == nil {
			vulns[id] = &trivyVuln{}
		}
	}
	return vulns, nil
}

// rhelCPE matches the CPEs of Red Hat Enterprise Linux's main streams (BaseOS, AppStream and their like), whose
// release is the major version: cpe:/o:redhat:enterprise_linux:9::baseos. Extended support streams (rhel_eus,
// rhel_aus and the like) are other products.
var rhelCPE = regexp.MustCompile(`^cpe:/[ao]:redhat:enterprise_linux:(\d+)(::|$)`)

// redHatReleases maps the Red Hat CPE indices the DB stores to the major releases they name.
func redHatReleases(tx *bolt.Tx) map[int]string {
	out := map[int]string{}
	root := tx.Bucket([]byte("Red Hat CPE"))
	if root == nil {
		return out
	}
	b := root.Bucket([]byte("cpe"))
	if b == nil {
		return out
	}
	_ = b.ForEach(func(k, v []byte) error {
		i, err := strconv.Atoi(string(k))
		var cpe string
		if err != nil || json.Unmarshal(v, &cpe) != nil {
			return nil
		}
		if m := rhelCPE.FindStringSubmatch(cpe); m != nil {
			out[i] = m[1]
		}
		return nil
	})
	return out
}

// trivyBucketWalk walks one distribution bucket: a bucket per package, holding an advisory per vulnerability.
type trivyBucketWalk struct {
	family  trivyFamily
	release string
	source  trivyDataSource
	rhel    map[int]string
	vuln    func(id string) *trivyVuln
	emit    func(trivyRow) error
}

func (w *trivyBucketWalk) walk(ctx context.Context, b *bolt.Bucket) error {
	return b.ForEach(func(pkg []byte, v []byte) error {
		if v != nil || ctx.Err() != nil {
			return ctx.Err() // a value, not a package bucket
		}
		name := string(pkg)
		if strings.Contains(name, "::") {
			return nil // a Red Hat module stream's package (nodejs:18::nodejs): not matched by coordinates
		}
		return b.Bucket(pkg).ForEach(func(id, raw []byte) error {
			if raw == nil {
				return nil
			}
			var adv trivyAdvisory
			if err := json.Unmarshal(raw, &adv); err != nil {
				return fmt.Errorf("%w: %s %s: %w", ErrInvalidTrivyDB, name, id, err)
			}
			return w.advisory(name, string(id), &adv)
		})
	})
}

func (w *trivyBucketWalk) advisory(pkg, id string, adv *trivyAdvisory) error {
	if w.family.release == nil { // Red Hat: entries per CPE, each fixing some CVEs
		for _, e := range adv.Entries {
			if e.Status == trivyStatusNotAffected {
				continue
			}
			var releases []string
			for _, i := range e.Affected {
				if r, ok := w.rhel[i]; ok && !slices.Contains(releases, r) {
					releases = append(releases, r)
				}
			}
			slices.Sort(releases)
			cves := e.Cves
			if len(cves) == 0 && strings.HasPrefix(id, "CVE-") {
				cves = append(cves, struct {
					ID       string
					Severity int
				}{ID: id})
			}
			for _, c := range cves {
				for _, rel := range releases {
					if err := w.row(pkg, c.ID, rel, e.FixedVersion, c.Severity, nil); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	if adv.Status == trivyStatusNotAffected {
		return nil
	}
	if len(adv.Entries) == 0 {
		return w.row(pkg, id, w.release, adv.FixedVersion, adv.Severity, nil)
	}
	// Rocky Linux and AlmaLinux: a range per fix, for the architectures it was published for.
	for _, e := range adv.Entries {
		if e.Status == trivyStatusNotAffected {
			continue
		}
		if err := w.row(pkg, id, w.release, e.FixedVersion, adv.Severity, e.Arches); err != nil {
			return err
		}
	}
	return nil
}

func (w *trivyBucketWalk) row(pkg, id, release, fixed string, own int, arches []string) error {
	if id == "" {
		return nil
	}
	eco := w.family.ecosystem + ":" + release
	sev, src, vendor := trivySeverity(w.family.vendor, own, w.vuln(id))
	events := []RangeEvent{{Introduced: "0"}}
	if fixed != "" {
		events = append(events, RangeEvent{Fixed: fixed})
	}
	att := Attribution{Source: SourceTrivy, Name: w.source.Name, URL: w.source.URL}
	if att.Name == "" {
		att.Name = "Trivy DB: " + w.family.ecosystem
	}
	if w.family.Name == "redhat" && strings.HasPrefix(id, "CVE-") {
		att.URL = "https://access.redhat.com/security/cve/" + id
	}
	return w.emit(trivyRow{id: id, aff: Affected{Ecosystem: eco, Name: NormalizeName(eco, pkg),
		Ranges: []Range{{Type: "ECOSYSTEM", Events: events}}, Severity: sev, SeveritySource: src, VendorSeverity: vendor,
		Attribution: &att, Arches: slices.Clone(arches)}})
}

// trivyAdvisoryRow is the vuln_advisories row of a Trivy DB vulnerability: the gate rates its packages by their
// entries (Affected.Severity); the advisory's own rating is the highest of every source's.
func trivyAdvisoryRow(id string, v *trivyVuln, updated time.Time) []any {
	severity, _, _ := trivySeverity("", 0, v)
	var score float64
	for _, c := range v.CVSS {
		score = max(score, c.V3Score, c.V40Score)
	}
	summary := v.Title
	if summary == "" {
		summary, _, _ = strings.Cut(strings.TrimSpace(v.Description), "\n")
	}
	refs := []string{}
	for _, r := range v.References {
		if strings.HasPrefix(r, "https://") && len(refs) < 10 {
			refs = append(refs, clip(r, 2000))
		}
	}
	modified := updated
	switch {
	case v.LastModifiedDate != nil:
		modified = *v.LastModifiedDate
	case v.PublishedDate != nil:
		modified = *v.PublishedDate
	}
	return []any{id, []string{}, clip(summary, 500), severity, float32(score), v.PublishedDate, modified, refs}
}

// importTrivyFile replaces the Trivy feed's advisories with those of a Trivy DB file. The file is read and staged
// in temporary tables on one connection without any lock; only the swap into vuln_advisories and vuln_affected
// runs under the feeds' lock, in one short transaction, so OSV refreshes are not held up by the import. It returns
// the number of advisories, and imported false when another node imported the same database (etag) meanwhile.
func (s *Store) importTrivyFile(ctx context.Context, path string, meta trivyMeta, families []trivyFamily, etag string) (n int, imported bool, err error) {
	if meta.Version != trivySchemaVersion {
		return 0, false, fmt.Errorf("%w: schema version %d (only %d is supported)", ErrInvalidTrivyDB, meta.Version, trivySchemaVersion)
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() {
		// The staging tables live as long as the session: drop them, or the session with them.
		if _, err := conn.Exec(context.WithoutCancel(ctx), "DROP TABLE IF EXISTS trivy_adv, trivy_aff"); err != nil {
			_ = conn.Conn().Close(context.WithoutCancel(ctx))
		}
		conn.Release()
	}()
	start := time.Now()
	n, err = s.stageTrivy(ctx, conn, path, families, meta.UpdatedAt)
	if err != nil {
		return 0, false, err
	}
	metrics.VulnTrivyDBImportDuration.WithLabelValues("stage").Observe(time.Since(start).Seconds())
	err = db.WithLock(ctx, s.pool, db.LockKey("vuln-feeds"), func(ctx context.Context, _ *pgxpool.Conn) error {
		start := time.Now()
		defer func() { metrics.VulnTrivyDBImportDuration.WithLabelValues("swap").Observe(time.Since(start).Seconds()) }()
		// Fenced by the lock: the swap commits only while this node holds it.
		return db.Tx(ctx, conn, func(tx pgx.Tx) error {
			var prev string
			err := tx.QueryRow(ctx, "SELECT etag FROM vuln_feeds WHERE feed = $1", TrivyFeed).Scan(&prev)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if prev == etag {
				return nil // imported by another node meanwhile
			}
			for _, q := range []string{
				// Advisories are stored under the Trivy DB's namespace (trivyIDPrefix), with their own id as alias.
				`DELETE FROM vuln_affected WHERE feed = $1`,
				`DELETE FROM vuln_advisories WHERE starts_with(id, 'trivy:')`,
				`INSERT INTO vuln_advisories (id, aliases, summary, severity, score, published, modified, refs)
					SELECT 'trivy:' || id, ARRAY[id], summary, severity, score, published, modified, refs FROM trivy_adv`,
				`INSERT INTO vuln_affected (feed, advisory_id, ecosystem, name, data)
					SELECT $1, 'trivy:' || id, ecosystem, name, data FROM trivy_aff`,
			} {
				var args []any
				if strings.Contains(q, "$1") {
					args = []any{TrivyFeed}
				}
				if _, err := tx.Exec(ctx, q, args...); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO vuln_feeds (feed, etag, advisories, refreshed_at, checked_at, error)
				VALUES ($1, $2, $3, now(), now(), '') ON CONFLICT (feed) DO UPDATE SET etag = excluded.etag,
				advisories = excluded.advisories, refreshed_at = now(), checked_at = now(), error = ''`,
				TrivyFeed, etag, n); err != nil {
				return err
			}
			imported = true
			return s.bump(ctx, tx)
		})
	})
	return n, imported, err
}

// stageTrivy reads the DB file into the temporary tables trivy_adv and trivy_aff on conn, returning the number of
// advisories.
func (s *Store) stageTrivy(ctx context.Context, conn *pgxpool.Conn, path string, families []trivyFamily, updated time.Time) (int, error) {
	if _, err := conn.Exec(ctx, `DROP TABLE IF EXISTS trivy_adv, trivy_aff;
		CREATE TEMP TABLE trivy_adv (id text PRIMARY KEY, aliases text[], summary text, severity text, score real,
			published timestamptz, modified timestamptz, refs text[]);
		CREATE TEMP TABLE trivy_aff (id text, ecosystem text, name text, data jsonb)`); err != nil {
		return 0, err
	}
	// The walk runs in its own goroutine (a read transaction of the DB file) and hands rows to COPY.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	rows := make(chan trivyRow, 1024)
	type result struct {
		vulns map[string]*trivyVuln
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer close(rows)
		v, err := trivyWalk(ctx, path, families, func(r trivyRow) error {
			select {
			case rows <- r:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		done <- result{v, err}
	}()
	ids := map[string]bool{}
	_, copyErr := conn.CopyFrom(ctx, pgx.Identifier{"trivy_aff"}, []string{"id", "ecosystem", "name", "data"},
		pgx.CopyFromFunc(func() ([]any, error) {
			r, ok := <-rows
			if !ok {
				return nil, nil
			}
			data, err := json.Marshal(r.aff)
			if err != nil {
				return nil, err
			}
			ids[r.id] = true
			return []any{r.id, r.aff.Ecosystem, r.aff.Name, data}, nil
		}))
	if copyErr != nil {
		cancel()
		for range rows { // let the walk end
		}
	}
	res := <-done
	if err := errors.Join(copyErr, res.err); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, fmt.Errorf("%w: no advisories for the configured distributions", ErrInvalidTrivyDB)
	}
	sorted := slices.Sorted(func(yield func(string) bool) {
		for id := range ids {
			if !yield(id) {
				return
			}
		}
	})
	i := 0
	if _, err := conn.CopyFrom(ctx, pgx.Identifier{"trivy_adv"}, []string{"id", "aliases", "summary", "severity",
		"score", "published", "modified", "refs"}, pgx.CopyFromFunc(func() ([]any, error) {
		if i == len(sorted) {
			return nil, nil
		}
		id := sorted[i]
		i++
		return trivyAdvisoryRow(id, res.vulns[id], updated), nil
	})); err != nil {
		return 0, err
	}
	return len(sorted), nil
}

// trivyFamiliesKey is the part of the feed's etag that names the imported families: the same DB imported for
// other distributions is another import.
func trivyFamiliesKey(families []trivyFamily) string {
	names := make([]string, 0, len(families))
	for _, f := range families {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	return "|" + strings.Join(slices.Compact(names), ",")
}

// dropTrivy removes the Trivy DB's advisories and its feed once the feed is turned off: behind the feeds' lock, in
// one transaction, and only when there is something to remove. It reports whether it removed any.
func (s *Store) dropTrivy(ctx context.Context) (bool, error) {
	var present bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vuln_feeds WHERE feed = $1)
		OR EXISTS (SELECT 1 FROM vuln_affected WHERE feed = $1)`, TrivyFeed).Scan(&present); err != nil || !present {
		return false, err
	}
	dropped := false
	err := db.WithLock(ctx, s.pool, db.LockKey("vuln-feeds"), func(ctx context.Context, _ *pgxpool.Conn) error {
		// Fenced by the lock, as the import's swap.
		return db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
			dropped = false
			for _, q := range []string{
				`DELETE FROM vuln_affected WHERE feed = $1`,
				`DELETE FROM vuln_feeds WHERE feed = $1`,
			} {
				if _, err := tx.Exec(ctx, q, TrivyFeed); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `DELETE FROM vuln_advisories WHERE starts_with(id, 'trivy:')`); err != nil {
				return err
			}
			dropped = true
			return s.bump(ctx, tx)
		})
	})
	return dropped, err
}

// trivyFamiliesNamed returns the families of the given names (vulnerabilities.trivyDB.distributions); empty means
// the defaults.
func trivyFamiliesNamed(names []string) ([]trivyFamily, error) {
	if len(names) == 0 {
		names = DefaultTrivyDistributions()
	}
	var out []trivyFamily
	for _, n := range names {
		i := slices.IndexFunc(trivyFamilies, func(f trivyFamily) bool { return f.Name == n })
		if i < 0 {
			return nil, invalid("Trivy DB distribution %q must be one of %s", n, strings.Join(TrivyDistributions(), ", "))
		}
		out = append(out, trivyFamilies[i])
	}
	return out, nil
}
