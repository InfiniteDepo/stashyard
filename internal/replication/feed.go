// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// write inserts a feed row for a change of the repository repoID in tx, if the repository is a local one with
// replication enabled whose home is this site; otherwise it writes nothing. The row records the repository's uid,
// name and epoch, and the peers it grants now. Its seq is stamped later, by the sequencer.
func write(ctx context.Context, tx pgx.Tx, repoID int64, typ, path, digest string, size *int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO replication_feed (repository_uid, repository, repository_epoch, type, path,
			digest, size, peers)
		SELECT r.uid, r.name, r.replication_epoch, $2, $3, nullif($4, ''), $5,
			ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(r.config #> '{local,replication,peers}') = 'array'
				THEN r.config #> '{local,replication,peers}' ELSE '[]'::jsonb END))
		FROM repositories r
		WHERE r.id = $1 AND r.kind = 'local' AND r.replication_home IS NULL
		  AND r.config #>> '{local,replication,enabled}' = 'true'`, repoID, typ, path, digest, size)
	if err != nil {
		return fmt.Errorf("write replication feed: %w", err)
	}
	return nil
}

// InTx implements artifact.Hook: new content at a path, or its deletion.
func (s *Service) InTx(ctx context.Context, tx pgx.Tx, c artifact.Change) error {
	if c.Deleted {
		return write(ctx, tx, c.RepositoryID, EventDelete, c.Path, "", nil)
	}
	size := c.Size
	return write(ctx, tx, c.RepositoryID, EventPut, c.Path, c.Digest, &size)
}

// Committed implements artifact.Hook: it wakes the sequencer, if it runs on this node.
func (s *Service) Committed() { s.Kick() }

var _ artifact.Hook = (*Service)(nil)

// ArtifactUpdated is the artifact store's update hook (artifact.UpdateHook): the artifact at path kept its content
// and changed its legal hold, properties, metadata or package URL. Peers fetch its current record.
func (s *Service) ArtifactUpdated(ctx context.Context, tx pgx.Tx, repoID int64, path string) error {
	return write(ctx, tx, repoID, EventUpdate, path, "", nil)
}

var _ artifact.UpdateHook = (*Service)(nil).ArtifactUpdated

// RepositoryChanged is the repository store's change hook (repo.ChangeHook): a repository was created or changed,
// or is about to be deleted (the row still exists, so its uid and grants are recorded).
func (s *Service) RepositoryChanged(ctx context.Context, tx pgx.Tx, repoID int64, deleted bool) error {
	typ := EventRepositoryUpdate
	if deleted {
		typ = EventRepositoryDelete
	}
	return write(ctx, tx, repoID, typ, "", "", nil)
}

var _ repo.ChangeHook = (*Service)(nil).RepositoryChanged

// Kick wakes the sequencer if it runs on this node and is idle.
func (s *Service) Kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
