// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// CheckRepositories checks, at startup, that the repositories and artifactory.aliases agree with the names the API
// takes (ADR 0020, "Repository name mapping"): every alias names an existing repository, no alias is also a
// repository's name or a remote's <remote>-cache name, and no repository is called <remote>-cache for a remote
// <remote>. Each conflict is named.
func CheckRepositories(ctx context.Context, repos *repo.Store, aliases map[string]string) error {
	all, err := repos.List(ctx)
	if err != nil {
		return err
	}
	byName := map[string]*repo.Repository{}
	for _, rp := range all {
		byName[rp.Name] = rp
	}
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(aliases)) {
		target := aliases[key]
		if _, ok := byName[target]; !ok {
			errs = append(errs, fmt.Errorf("artifactory.aliases: %s maps to repository %s, which does not exist", key, target))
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

// CheckName refuses, while the API is enabled, a new repository whose name the API would read otherwise: an alias's
// key, <remote>-cache for an existing remote, or a remote <name> while a repository <name>-cache exists. It is the
// repository store's NameCheck, run in the creating transaction.
func (h *Handler) CheckName(ctx context.Context, tx pgx.Tx, r *repo.Repository) error {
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
