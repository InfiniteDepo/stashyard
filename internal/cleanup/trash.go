// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// TrashEntry is a soft-deleted artifact.
type TrashEntry struct {
	ID         int64     `json:"id"`
	Path       string    `json:"path"`
	Digest     string    `json:"digest"`
	Size       int64     `json:"size"`
	PURL       string    `json:"purl,omitempty"`
	UploadedAt time.Time `json:"uploadedAt"`
	DeletedAt  time.Time `json:"deletedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	DeletedBy  string    `json:"deletedBy"`
	Rule       string    `json:"rule,omitempty"`
	CleanupRun *int64    `json:"run,omitempty"`
}

// ListTrash returns up to limit trash entries of the repository whose path starts with prefix, ordered by path
// and then newest first, after the entry with id after (0 for the first page).
func (s *Service) ListTrash(ctx context.Context, rp *repo.Repository, prefix string, after int64, limit int) ([]TrashEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, path, blob_digest, size, coalesce(purl, ''), updated_at, deleted_at,
		expires_at, deleted_by, rule, run_id FROM trash
		WHERE repository_id = $1 AND starts_with(path, $2) AND expires_at > now()
			AND ($3 = 0 OR (path, -id) > (SELECT path, -id FROM trash WHERE id = $3))
		ORDER BY path, id DESC LIMIT $4`, rp.ID, prefix, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (TrashEntry, error) {
		var e TrashEntry
		err := row.Scan(&e.ID, &e.Path, &e.Digest, &e.Size, &e.PURL, &e.UploadedAt, &e.DeletedAt, &e.ExpiresAt,
			&e.DeletedBy, &e.Rule, &e.CleanupRun)
		return e, err
	})
}

// RestoreResult reports a restore.
type RestoreResult struct {
	Restored []string `json:"restored"`
	// Conflicts are paths where an artifact exists again; their trash entries are kept.
	Conflicts []string `json:"conflicts"`
}

// Restore moves trash entries back to the repository, by id, or every entry under prefix when ids is empty. Of
// several entries for one path, the most recently deleted is restored. A restored artifact counts as uploaded now,
// so the rule that deleted it does not delete it again at the next run.
func (s *Service) Restore(ctx context.Context, rp *repo.Repository, ids []int64, prefix, actor, ip string) (*RestoreResult, error) {
	out := &RestoreResult{Restored: []string{}, Conflicts: []string{}}
	if ids == nil {
		ids = []int64{} // NULL would make cardinality() NULL
	}
	var qr artifact.QuotaResult
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock the blobs first: garbage collection checks references while holding the blob row, so it either sees
		// the trash row (and keeps the blob) or runs after the restore and sees the artifact.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM blobs WHERE digest IN (SELECT blob_digest FROM trash
			WHERE repository_id = $1 AND (id = ANY($2) OR (cardinality($2) = 0 AND starts_with(path, $3))))
			ORDER BY digest FOR UPDATE`, rp.ID, ids, prefix); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (path) id, path FROM trash
			WHERE repository_id = $1 AND expires_at > now() AND (id = ANY($2) OR (cardinality($2) = 0 AND starts_with(path, $3)))
			ORDER BY path, deleted_at DESC, id DESC`, rp.ID, ids, prefix)
		if err != nil {
			return err
		}
		type entry struct {
			ID   int64
			Path string
		}
		entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[entry])
		if err != nil {
			return err
		}
		chosen := make([]int64, len(entries))
		for i, e := range entries {
			chosen[i] = e.ID
		}
		// One statement restores them all, then the quota is checked, as for an upload: the same lock order as
		// Put (the artifact rows, then the repository's usage row if it has a hard limit), so a restore and an
		// upload racing on a path wait for each other instead of deadlocking.
		rows, err = tx.Query(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size, content_type,
				metadata, purl, licenses, published_at, created_at, updated_at, last_downloaded_at, download_count,
				uploaded_by)
			SELECT repository_id, path, blob_digest, size, content_type, metadata, purl, licenses, published_at,
				created_at, now(), last_downloaded_at, download_count, uploaded_by FROM trash WHERE id = ANY($1)
			ON CONFLICT (repository_id, path) DO NOTHING
			RETURNING repository_id, path, blob_digest, size, coalesce(content_type, ''), coalesce(uploaded_by, '')`, chosen)
		if err != nil {
			return err
		}
		restored, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (artifact.Change, error) {
			var c artifact.Change
			err := r.Scan(&c.RepositoryID, &c.Path, &c.Digest, &c.Size, &c.ContentType, &c.UploadedBy)
			return c, err
		})
		if err != nil {
			return err
		}
		var restoredBytes int64
		done := map[string]bool{}
		for _, c := range restored {
			restoredBytes += c.Size
			done[c.Path] = true
		}
		var restoredIDs []int64
		for _, e := range entries {
			if done[e.Path] {
				out.Restored = append(out.Restored, e.Path)
				restoredIDs = append(restoredIDs, e.ID)
			} else {
				out.Conflicts = append(out.Conflicts, e.Path)
			}
		}
		// A restore adds to the repository like an upload, so a hard quota refuses one that would exceed it.
		if qr, err = artifact.CheckQuota(ctx, tx, rp.ID, restoredBytes, int64(len(restored)), actor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE blobs SET touched_at = now() WHERE digest IN (SELECT blob_digest FROM trash
			WHERE id = ANY($1))`, restoredIDs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM trash WHERE id = ANY($1)`, restoredIDs); err != nil {
			return err
		}
		// A restored file is uploaded again, as far as exports and webhooks are concerned.
		if s.hook != nil {
			for _, c := range restored {
				if err := s.hook.InTx(ctx, tx, c); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	qr.Log(s.log)
	if qr.Warning != "" {
		quota.Warn(ctx, qr.Warning)
	}
	if s.hook != nil && len(out.Restored) > 0 {
		s.hook.Committed()
	}
	if s.audit != nil && len(out.Restored) > 0 {
		s.audit.Record(ctx, audit.Entry{Actor: actor, Action: "cleanup.restore", Target: rp.Name, IP: ip, Success: true,
			Details: map[string]any{"restored": out.Restored, "conflicts": out.Conflicts}})
	}
	return out, nil
}

// PurgeTrash deletes trash entries of the repository now, by id, or every entry when ids is empty. Their blobs
// are reclaimed by garbage collection.
func (s *Service) PurgeTrash(ctx context.Context, rp *repo.Repository, ids []int64, actor, ip string) (int64, error) {
	if ids == nil {
		ids = []int64{}
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM trash WHERE repository_id = $1 AND (id = ANY($2) OR cardinality($2) = 0)`,
		rp.ID, ids)
	if err != nil {
		return 0, err
	}
	if s.audit != nil && tag.RowsAffected() > 0 {
		s.audit.Record(ctx, audit.Entry{Actor: actor, Action: "cleanup.purge", Target: rp.Name, IP: ip, Success: true,
			Details: map[string]any{"entries": tag.RowsAffected(), "ids": ids}})
	}
	return tag.RowsAffected(), nil
}

// PurgeExpired deletes trash entries past their retention, across repositories, with an audit entry per
// repository.
func (s *Service) PurgeExpired(ctx context.Context) (int64, error) {
	rows, err := s.pool.Query(ctx, `WITH d AS (DELETE FROM trash WHERE expires_at <= now() RETURNING repository_id)
		SELECT r.name, count(*) FROM d JOIN repositories r ON r.id = d.repository_id GROUP BY r.name ORDER BY r.name`)
	if err != nil {
		return 0, err
	}
	type purged struct {
		Repository string
		Entries    int64
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[purged])
	if err != nil {
		return 0, err
	}
	var total int64
	for _, p := range list {
		total += p.Entries
		if s.audit != nil {
			s.audit.Record(ctx, audit.Entry{Actor: SystemActor, Action: "cleanup.purge", Target: p.Repository,
				Success: true, Details: map[string]any{"entries": p.Entries, "expired": true}})
		}
	}
	if total > 0 {
		s.log.Info("purged expired trash", "entries", total)
	}
	return total, nil
}
