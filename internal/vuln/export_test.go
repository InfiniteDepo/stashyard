// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PURLTypes returns the registered package URL types by type: the OSV ecosystem, or "release" for distribution
// types, whose ecosystem depends on the release.
func PURLTypes() map[string]string {
	purlMu.RLock()
	defer purlMu.RUnlock()
	out := map[string]string{}
	for k, t := range purlTypes {
		out[k] = t.Ecosystem
		if t.Release != nil {
			out[k] = "release"
		}
	}
	return out
}

// PreviousReleaseFindings matches a package version the way a node of the release before the Trivy DB does during a
// rolling upgrade: with that release's query (verbatim: the join on id alone, no source column) and without
// stripping the Trivy DB's namespace from the ids it reads. Its match is today's, whose merging of records by id and
// alias is that release's.
func PreviousReleaseFindings(ctx context.Context, pool *pgxpool.Pool, purl string) ([]Finding, error) {
	pkg, err := ParsePURL(purl)
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(ctx, `SELECT a.id, a.aliases, a.summary, a.severity, a.score, a.published, a.modified,
		a.refs, f.data FROM vuln_affected f JOIN vuln_advisories a ON a.id = f.advisory_id
		WHERE f.name = $1 AND (f.ecosystem = $2 OR starts_with(f.ecosystem, $2 || ':'))`, pkg.Name, pkg.Ecosystem)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cands []candidate
	for rows.Next() {
		var c candidate
		var score float32
		var data []byte
		if err := rows.Scan(&c.adv.ID, &c.adv.Aliases, &c.adv.Summary, &c.adv.Severity, &score, &c.adv.Published,
			&c.adv.Modified, &c.adv.Refs, &data); err != nil {
			return nil, err
		}
		c.adv.Score = float64(score)
		if err := json.Unmarshal(data, &c.aff); err != nil {
			return nil, err
		}
		cands = append(cands, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return match(cands, pkg.Version), nil
}

// SetOSVCaps lowers the caps on an OSV export's entries and unpacked size until the returned function restores them.
func SetOSVCaps(entries int, unpacked int64) (restore func()) {
	oldEntries, oldUnpacked := maxOSVEntries, maxOSVUnpacked
	maxOSVEntries, maxOSVUnpacked = entries, unpacked
	return func() { maxOSVEntries, maxOSVUnpacked = oldEntries, oldUnpacked }
}
