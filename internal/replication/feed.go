// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/system"
)

// ErrFenced is returned for a change to a repository fenced for the promotion of a replica at another site.
var ErrFenced = fmt.Errorf("%w: the repository is fenced", httpx.ErrConflict)

// write inserts a feed row for a change of an artifact of the repository repoID in tx, if the repository is a local
// one with replication enabled whose home is this site; otherwise it writes nothing. The row records the repository's
// uid, name and epoch, and the peers it grants now. Its seq is stamped later, by the sequencer.
//
// It also refuses the change (ErrFenced, rolling the transaction back) if the repository is fenced. The repository
// row is share-locked to read that, so a fence, which updates the row, either commits first and is seen here, or
// waits until this change commits: every change of a fenced repository is in the feed before the fence's own row.
func write(ctx context.Context, tx pgx.Tx, repoID int64, typ, path, digest string, size *int64) error {
	var (
		name   string
		fenced bool
	)
	err := tx.QueryRow(ctx, `WITH r AS (SELECT id, uid, name, kind, replication_epoch, replication_home,
			replication_fenced_at, config FROM repositories WHERE id = $1 FOR SHARE),
		ins AS (INSERT INTO replication_feed (repository_uid, repository, repository_epoch, type, path, digest, size,
				peers)
			SELECT r.uid, r.name, r.replication_epoch, $2, $3, nullif($4, ''), $5, `+feedPeers+` FROM r
			WHERE r.kind = 'local' AND r.replication_home IS NULL AND r.replication_fenced_at IS NULL
			  AND r.config #>> '{local,replication,enabled}' = 'true'
			RETURNING 1)
		SELECT r.name, r.replication_fenced_at IS NOT NULL FROM r`, repoID, typ, path, digest, size).Scan(&name, &fenced)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("write replication feed: %w", err)
	}
	if fenced {
		return fmt.Errorf("%w: repository %s is fenced (read-only) while a replica at another site is promoted to be "+
			"its home; write to the new home", ErrFenced, name)
	}
	return nil
}

// feedPeers is the peers a repository r grants, for a feed row.
const feedPeers = `ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(r.config #> '{local,replication,peers}') = 'array'
	THEN r.config #> '{local,replication,peers}' ELSE '[]'::jsonb END))`

// insert writes a feed row for a change of the repository repoID itself (its definition, its deletion, a fence), if it
// is a local repository whose home is this site and replication is enabled, or always is set (the change that turned
// it off).
func insert(ctx context.Context, tx pgx.Tx, repoID int64, typ string, always bool) error {
	_, err := tx.Exec(ctx, `INSERT INTO replication_feed (repository_uid, repository, repository_epoch, type, path,
			digest, size, peers)
		SELECT r.uid, r.name, r.replication_epoch, $2, '', NULL, NULL, `+feedPeers+`
		FROM repositories r
		WHERE r.id = $1 AND r.kind = 'local' AND r.replication_home IS NULL
		  AND ($3 OR r.config #>> '{local,replication,enabled}' = 'true')`, repoID, typ, always)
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
//
// A fenced repository is neither changed nor deleted (a delete and a create would make a writable home), except by
// its demotion; the store has locked its row, which orders this with Fence.
func (s *Service) RepositoryChanged(ctx context.Context, tx pgx.Tx, id int64, old, cur *repo.Repository) error {
	if _, demoting := ctx.Value(changeKey{}).(*demotion); !demoting {
		var (
			name   string
			fenced bool
		)
		err := tx.QueryRow(ctx, `SELECT name, replication_fenced_at IS NOT NULL FROM repositories WHERE id = $1`, id).
			Scan(&name, &fenced)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if fenced {
			return fmt.Errorf("%w: %s is fenced (read-only) for the promotion of a replica at another site: its "+
				"definition cannot change, nor can it be deleted, until it is unfenced or demoted", httpx.ErrConflict, name)
		}
	}
	switch {
	case old != nil && cur != nil && old.IsReplica() && !cur.IsReplica():
		// A replica promoted to be the home (Promote): from here on it is a home like any other.
		if err := s.promoted(ctx, tx, id, old); err != nil {
			return err
		}
	case cur != nil && (cur.IsReplica() || (old != nil && old.IsReplica())):
		if err := s.replicaChanged(ctx, tx, id, old, cur); err != nil {
			return err
		}
		if old != nil && !old.IsReplica() {
			return s.demoted(ctx, tx, id, old, cur)
		}
		return nil
	}
	if cur == nil {
		return insert(ctx, tx, id, EventRepositoryDelete, false)
	}
	if cur.Replicated() && (old == nil || !old.Replicated()) {
		if err := allNodesReplicate(ctx, tx); err != nil {
			return err
		}
	}
	if old == nil {
		return insert(ctx, tx, id, EventRepositoryUpdate, false)
	}
	if !old.Replicated() && !cur.Replicated() {
		return nil
	}
	if err := insert(ctx, tx, id, EventRepositoryUpdate, true); err != nil {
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
