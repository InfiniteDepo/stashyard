// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// reservedName is the one repository name the API cannot serve: /artifactory/api/... are its endpoints, so a
// repository called api could not be reached under the prefix.
const reservedName = "api"

// CheckRepositories checks, at startup, that the repositories and artifactory.aliases agree with the names the API
// takes (ADR 0020, "Repository name mapping"): no repository is called api (reservedName), no alias is also a
// repository's name or a remote's <remote>-cache name, and no repository is called <remote>-cache for a remote
// <remote>. Each conflict is named. An alias whose
// target does not exist (deleted since, say) is only logged: it answers like a missing repository, and refusing to
// start for it would stop every node after one delete.
func CheckRepositories(ctx context.Context, repos *repo.Store, aliases map[string]string, log *slog.Logger) error {
	all, err := repos.List(ctx)
	if err != nil {
		return err
	}
	byName := map[string]*repo.Repository{}
	for _, rp := range all {
		byName[rp.Name] = rp
	}
	var errs []error
	if _, ok := byName[reservedName]; ok {
		errs = append(errs, fmt.Errorf("repository %s cannot be served by the Artifactory-compatible API, whose "+
			"endpoints are under /artifactory/%s/; rename the repository (and give it an alias in artifactory.aliases "+
			"if clients must keep the key), or turn artifactory.enabled off", reservedName, reservedName))
	}
	for _, key := range slices.Sorted(maps.Keys(aliases)) {
		target := aliases[key]
		if _, ok := byName[target]; !ok {
			log.Warn("artifactory.aliases: an alias names a repository that does not exist; it answers like a "+
				"missing repository", "alias", key, "repository", target)
		}
		if _, ok := byName[key]; ok {
			errs = append(errs, fmt.Errorf("artifactory.aliases: %s is also the name of a repository; remove the alias or rename the repository", key))
		}
		if base, ok := strings.CutSuffix(key, cacheSuffix); ok {
			if rp := byName[base]; rp != nil && rp.Kind == repo.Remote {
				errs = append(errs, fmt.Errorf("artifactory.aliases: %s is the name of remote repository %s's cache", key, base))
			}
		}
	}
	for _, rp := range all {
		if rp.Kind != repo.Remote {
			continue
		}
		if _, ok := byName[rp.Name+cacheSuffix]; ok {
			errs = append(errs, fmt.Errorf("repository %s%s clashes with the cache of remote repository %s, which the "+
				"Artifactory-compatible API names %s%s; rename one of them, or turn artifactory.enabled off",
				rp.Name, cacheSuffix, rp.Name, rp.Name, cacheSuffix))
		}
	}
	return errors.Join(errs...)
}

// namesLock serialises the creating transactions while the API is enabled, so that two that would conflict (a
// remote x and a repository x-cache) cannot both pass CheckName before either commits.
var namesLock = db.LockKey("repository-names")

// CheckName refuses, while the API is enabled, a new repository whose name the API would read otherwise: api (its
// endpoints), an alias's key, <remote>-cache for an existing remote, or a remote <name> while a repository or an
// alias <name>-cache exists. It is the repository store's NameCheck, run in the creating transaction, which it holds a lock for until
// it ends.
func (h *Handler) CheckName(ctx context.Context, tx pgx.Tx, r *repo.Repository) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", namesLock); err != nil {
		return err
	}
	if r.Name == reservedName {
		return fmt.Errorf("%w: %s is reserved while the Artifactory-compatible API is enabled: its endpoints are "+
			"under /artifactory/%s/; choose another name", repo.ErrInvalid, r.Name, reservedName)
	}
	if _, ok := h.opts.Aliases[r.Name]; ok {
		return fmt.Errorf("%w: %s is an alias in artifactory.aliases; choose another name", repo.ErrInvalid, r.Name)
	}
	exists := func(name string, kind repo.Kind) (bool, error) {
		var n int
		q := "SELECT count(*) FROM repositories WHERE name = $1"
		args := []any{name}
		if kind != "" {
			q += " AND kind = $2"
			args = append(args, kind)
		}
		err := tx.QueryRow(ctx, q, args...).Scan(&n)
		return n > 0, err
	}
	if base, ok := strings.CutSuffix(r.Name, cacheSuffix); ok && base != "" {
		found, err := exists(base, repo.Remote)
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("%w: %s is how the Artifactory-compatible API names the cache of remote repository %s; "+
				"choose another name", repo.ErrInvalid, r.Name, base)
		}
	}
	if r.Kind == repo.Remote {
		if _, ok := h.opts.Aliases[r.Name+cacheSuffix]; ok {
			return fmt.Errorf("%w: the Artifactory-compatible API names this remote's cache %s%s, which is an alias "+
				"in artifactory.aliases; choose another name", repo.ErrInvalid, r.Name, cacheSuffix)
		}
		found, err := exists(r.Name+cacheSuffix, "")
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("%w: the Artifactory-compatible API names this remote's cache %s%s, which is already a "+
				"repository; choose another name", repo.ErrInvalid, r.Name, cacheSuffix)
		}
	}
	return nil
}
