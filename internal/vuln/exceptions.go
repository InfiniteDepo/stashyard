// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/notify"
)

// Errors.
var (
	ErrNotFound = fmt.Errorf("%w", httpx.ErrNotFound)
	ErrInvalid  = fmt.Errorf("invalid: %w", httpx.ErrBadRequest)
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Rules an exception can waive besides vulnerabilities.
const (
	RuleLicense = "license"
	RuleMinAge  = "min-age"
	// RuleContentScan fails package archives that could not be content-scanned (over the size limits, unsafe
	// or unreadable), so they are not served unscanned in block mode.
	RuleContentScan = "content-scan"
)

// Exception accepts the risk of specific vulnerabilities (or rules) for a package, version range or digest in a
// repository, until it expires (requirements §6).
type Exception struct {
	ID int64 `json:"id"`
	// Repository is a repository name, or "*" for every repository (admins only).
	Repository string `json:"repository"`
	// Package is a package URL without a version, e.g. pkg:npm/lodash. Set Package or Digest.
	Package   string `json:"package,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name,omitempty"`
	// Versions is a constraint such as ">=4.17.0, <4.17.21", an exact version, or empty for every version.
	Versions string `json:"versions,omitempty"`
	// Digest matches one artifact content, e.g. a container image.
	Digest string `json:"digest,omitempty"`
	// Advisories lists accepted advisory ids or aliases; "*" accepts every vulnerability.
	Advisories []string `json:"advisories"`
	// Rules lists waived rules: license, min-age, content-scan, and malicious (administrators only), which with
	// the advisories it names accepts a known malicious package.
	Rules     []string  `json:"rules"`
	Reason    string    `json:"reason"`
	Approver  string    `json:"approver"`
	ExpiresAt time.Time `json:"expiresAt"`
	CreatedAt time.Time `json:"createdAt"`
}

// parsePackageRef parses a package URL whose version is optional.
func parsePackageRef(s string) (eco, name string, err error) {
	p, err := packageurl.FromString(s)
	if err != nil {
		return "", "", invalid("package %q: %v", s, err)
	}
	p.Version = "0"
	pkg, err := ParsePURL(p.ToString())
	if err != nil {
		return "", "", invalid("package %q: %v", s, err)
	}
	return pkg.Ecosystem, pkg.Name, nil
}

// validate normalizes e and checks it. maxLifetime caps the expiry.
func (e *Exception) validate(now time.Time, maxLifetime time.Duration) error {
	if e.Repository == "" {
		return httpx.WithField("repository", invalid("repository is required (a name, or * for all)"))
	}
	if e.Package == "" && e.Digest == "" {
		return httpx.WithField("package", invalid("set package (a package URL without version) or digest"))
	}
	e.Ecosystem, e.Name = "", ""
	if e.Package != "" {
		eco, name, err := parsePackageRef(e.Package)
		if err != nil {
			return httpx.WithField("package", err)
		}
		e.Ecosystem, e.Name = eco, name
		if _, err := parseConstraint(e.Versions, comparerFor(eco)); err != nil {
			return httpx.WithField("versions", err)
		}
	} else if e.Versions != "" {
		return httpx.WithField("versions", invalid("versions needs package"))
	}
	if e.Digest != "" && !strings.HasPrefix(e.Digest, "sha256:") {
		return httpx.WithField("digest", invalid("digest must be sha256:<hex>"))
	}
	if e.Advisories == nil {
		e.Advisories = []string{}
	}
	if e.Rules == nil {
		e.Rules = []string{}
	}
	for _, r := range e.Rules {
		if r != RuleLicense && r != RuleMinAge && r != RuleContentScan && r != RuleMalicious {
			return httpx.WithField("rules", invalid("rules: %q must be license, min-age, content-scan or malicious", r))
		}
	}
	if WaivesMalicious(e.Rules) && !slices.ContainsFunc(e.Advisories, isMaliciousID) {
		return httpx.WithField("advisories", invalid("rules: malicious needs the malicious-package reports it accepts (MAL-...) listed in advisories"))
	}
	if len(e.Advisories) == 0 && len(e.Rules) == 0 {
		return httpx.WithField("advisories", invalid("list accepted advisories (or *) or waived rules"))
	}
	e.Reason = strings.TrimSpace(e.Reason)
	if e.Reason == "" {
		return httpx.WithField("reason", invalid("reason is required"))
	}
	if !e.ExpiresAt.After(now) {
		return httpx.WithField("expiresAt", invalid("expiresAt must be in the future"))
	}
	if e.ExpiresAt.After(now.Add(maxLifetime)) {
		return httpx.WithField("expiresAt", invalid("expiresAt must be within %s", formatDays(maxLifetime)))
	}
	return nil
}

func formatDays(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return d.String()
}

// matches reports whether the exception covers the artifact (package or digest) in repository rp.
func (e *Exception) matches(rp string, pkg *Package, digest string, now time.Time) bool {
	if !e.ExpiresAt.After(now) || (e.Repository != "*" && e.Repository != rp) {
		return false
	}
	if e.Digest != "" && e.Digest != digest {
		return false
	}
	if e.Name != "" {
		if pkg == nil || pkg.Name != e.Name || (pkg.Ecosystem != e.Ecosystem && !strings.HasPrefix(pkg.Ecosystem, e.Ecosystem+":")) {
			return false
		}
		c, err := parseConstraint(e.Versions, comparerFor(pkg.Ecosystem))
		if err != nil || !c(pkg.Version) {
			return false
		}
	}
	return true
}

// acceptsFinding reports whether the exception accepts the finding. Naming any of a finding's ids is enough when
// the finding is one issue. A finding that carries several CVE ids (or, without CVEs, several GHSA ids) may
// bundle distinct issues, so then every one of them must be named: accepting a low-severity CVE never waives a
// critical one merged with it.
func (e *Exception) acceptsFinding(f *Finding) bool {
	if slices.Contains(e.Advisories, "*") {
		return true
	}
	var primary []string
	for _, prefix := range []string{"CVE-", "GHSA-"} {
		for _, id := range append([]string{f.ID}, f.Aliases...) {
			if strings.HasPrefix(id, prefix) && !slices.Contains(primary, id) {
				primary = append(primary, id)
			}
		}
		if len(primary) > 0 {
			break
		}
	}
	if len(primary) > 1 {
		for _, id := range primary {
			if !slices.Contains(e.Advisories, id) {
				return false
			}
		}
		return true
	}
	return slices.ContainsFunc(e.Advisories, f.HasID)
}

func (e *Exception) waives(rule string) bool { return slices.Contains(e.Rules, rule) }

// parseConstraint parses "", "1.2.3", or comma-separated comparisons such as ">=1.0, <2.0".
func parseConstraint(s string, cmp Comparer) (func(v string) bool, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return func(string) bool { return true }, nil
	}
	type term struct {
		op, v string
	}
	var terms []term
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		op := "="
		for _, o := range []string{">=", "<=", "!=", "==", ">", "<", "="} {
			if strings.HasPrefix(part, o) {
				op, part = o, strings.TrimSpace(part[len(o):])
				if op == "==" {
					op = "="
				}
				break
			}
		}
		if part == "" {
			return nil, invalid("versions %q: missing version", s)
		}
		if _, ok := cmp(part, part); !ok {
			return nil, invalid("versions %q: %q is not a valid version", s, part)
		}
		terms = append(terms, term{op, part})
	}
	return func(v string) bool {
		for _, t := range terms {
			c, ok := cmp(v, t.v)
			if !ok {
				return false
			}
			var pass bool
			switch t.op {
			case "=":
				pass = c == 0
			case "!=":
				pass = c != 0
			case ">":
				pass = c > 0
			case ">=":
				pass = c >= 0
			case "<":
				pass = c < 0
			case "<=":
				pass = c <= 0
			}
			if !pass {
				return false
			}
		}
		return true
	}, nil
}

const exceptionColumns = `id, repository, ecosystem, name, versions, digest, advisories, rules, reason, approver,
	expires_at, created_at`

func scanException(row pgx.Row) (*Exception, error) {
	var e Exception
	if err := row.Scan(&e.ID, &e.Repository, &e.Ecosystem, &e.Name, &e.Versions, &e.Digest, &e.Advisories, &e.Rules,
		&e.Reason, &e.Approver, &e.ExpiresAt, &e.CreatedAt); err != nil {
		return nil, err
	}
	if e.Name != "" {
		e.Package = packageRef(e.Ecosystem, e.Name)
	}
	return &e, nil
}

// packageRef rebuilds a version-less package URL for display.
func packageRef(eco, name string) string {
	purlMu.RLock()
	defer purlMu.RUnlock()
	for _, t := range purlTypes {
		// Distribution types have no fixed ecosystem; an empty one must never match.
		if t.Ecosystem != "" && t.Ecosystem == eco {
			ns, n := "", name
			switch t.NamespaceSep {
			case "":
			case "/":
				if i := strings.LastIndex(name, "/"); i > 0 {
					ns, n = name[:i], name[i+1:]
				}
			default:
				ns, n, _ = strings.Cut(name, t.NamespaceSep)
			}
			return packageurl.NewPackageURL(t.Type, ns, n, "", nil, "").ToString()
		}
	}
	return eco + "/" + name
}

// CreateException stores e, after validation. approver is the caller's name.
func (s *Store) CreateException(ctx context.Context, e *Exception, approver string, maxLifetime time.Duration) (*Exception, error) {
	if err := e.validate(time.Now(), maxLifetime); err != nil {
		return nil, err
	}
	var out *Exception
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = insertException(ctx, tx, e, approver)
		return err
	})
	return out, err
}

// GetException returns one exception.
func (s *Store) GetException(ctx context.Context, id int64) (*Exception, error) {
	e, err := scanException(s.pool.QueryRow(ctx, "SELECT "+exceptionColumns+" FROM vuln_exceptions WHERE id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("exception %d %w", id, ErrNotFound)
	}
	return e, err
}

// ListExceptions returns exceptions, newest first; expired ones only if includeExpired.
func (s *Store) ListExceptions(ctx context.Context, includeExpired bool) ([]*Exception, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+exceptionColumns+` FROM vuln_exceptions
		WHERE $1 OR expires_at > now() ORDER BY id DESC`, includeExpired)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Exception{}
	for rows.Next() {
		e, err := scanException(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteException removes an exception.
func (s *Store) DeleteException(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM vuln_exceptions WHERE id = $1", id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("exception %d %w", id, ErrNotFound)
		}
		return notify.Publish(ctx, tx, Topic, "exceptions")
	})
}
