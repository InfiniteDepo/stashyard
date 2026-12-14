// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/system"
)

// write inserts a feed row for a change of the repository repoID in tx, if the repository is a local one with
// replication enabled whose home is this site; otherwise it writes nothing. The row records the repository's uid,
// name and epoch, and the peers it grants now. Its seq is stamped later, by the sequencer.
func write(ctx context.Context, tx pgx.Tx, repoID int64, typ, path, digest string, size *int64) error {
	return insert(ctx, tx, repoID, typ, path, digest, size, false)
}

// insert is write; with always, the row is written even if replication is off now (the change that turned it off).
func insert(ctx context.Context, tx pgx.Tx, repoID int64, typ, path, digest string, size *int64, always bool) error {
	_, err := tx.Exec(ctx, `INSERT INTO replication_feed (repository_uid, repository, repository_epoch, type, path,
			digest, size, peers)
		SELECT r.uid, r.name, r.replication_epoch, $2, $3, nullif($4, ''), $5,
			ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(r.config #> '{local,replication,peers}') = 'array'
				THEN r.config #> '{local,replication,peers}' ELSE '[]'::jsonb END))
		FROM repositories r
		WHERE r.id = $1 AND r.kind = 'local' AND r.replication_home IS NULL
		  AND ($6 OR r.config #>> '{local,replication,enabled}' = 'true')`, repoID, typ, path, digest, size, always)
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
//
// A change to a repository that is replicated before or after it writes a repository.update row, the change that
// turns replication off included. A peer that loses the repository (replication turned off, or the peer no longer
// in local.replication.peers) loses its cursor in the same transaction: changes made while it has no access are not
// in its feed, so if it gets the repository back it starts again from a snapshot (the feed refuses a peer without a
// cursor), and never takes up an old cursor across the gap.
func (s *Service) RepositoryChanged(ctx context.Context, tx pgx.Tx, id int64, old, cur *repo.Repository) error {
	if cur != nil && (cur.IsReplica() || (old != nil && old.IsReplica())) {
		return s.replicaChanged(ctx, tx, id, old, cur)
	}
	if cur == nil {
		return write(ctx, tx, id, EventRepositoryDelete, "", "", nil)
	}
	if cur.Replicated() && (old == nil || !old.Replicated()) {
		if err := allNodesReplicate(ctx, tx); err != nil {
			return err
		}
	}
	if old == nil {
		return write(ctx, tx, id, EventRepositoryUpdate, "", "", nil)
	}
	if !old.Replicated() && !cur.Replicated() {
		return nil
	}
	if err := insert(ctx, tx, id, EventRepositoryUpdate, "", "", nil, true); err != nil {
		return err
	}
	// The repository row is updated already: the cursors of peers it does not grant now go.
	if _, err := tx.Exec(ctx, `DELETE FROM replication_peer_cursors c USING repositories r, replication_peers p
		WHERE r.id = $1 AND c.repository_uid = r.uid AND p.id = c.peer_id AND NOT (`+grantsPeer+`)`, id); err != nil {
		return fmt.Errorf("drop the cursors of peers that lost a repository: %w", err)
	}
	return nil
}

var _ repo.ChangeHook = (*Service)(nil).RepositoryChanged

// allNodesReplicate refuses to turn replication on while a live node runs a build that does not write the feed (a
// rolling upgrade from an earlier release): that node's uploads would not reach the feed, and its updates of the
// repository would drop local.replication, which it does not know, turning replication off unannounced.
func allNodesReplicate(ctx context.Context, tx pgx.Tx) error {
	old, err := system.NodesWithout(ctx, tx, system.FeatureReplication)
	if err != nil {
		return err
	}
	if len(old) > 0 {
		return fmt.Errorf("%w: replication cannot be turned on while nodes of an earlier release serve: %s; finish "+
			"the upgrade first", httpx.ErrConflict, strings.Join(old, ", "))
	}
	return nil
}

// Kick wakes the sequencer if it runs on this node and is idle.
func (s *Service) Kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
