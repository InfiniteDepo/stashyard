// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/system"
)

// pullerLock is held by the node that runs the puller: one node pulls every replica of the site.
var pullerLock = db.LockKey("replication-puller")

// Intervals of the puller.
const (
	// infoInterval is how often the puller asks each home for its info (its nodes' builds, its protocol).
	infoInterval = time.Minute
	// parkedInterval is how often a live replica retries the changes it parked as divergence.
	parkedInterval = time.Minute
	// parkedBatch bounds the parked paths one pull retries.
	parkedBatch = 100
	// localPage bounds the replica's own paths read at once when comparing with a snapshot page.
	localPage = 1000
)

var (
	// errStale: the replica's row changed meanwhile (an admin action, or its definition): the pull reads it again.
	errStale = errors.New("replication: the replica changed meanwhile")
	// errDiverged: the replica cannot follow its home without a resync (the home deleted the repository, or its
	// epoch went back).
	errDiverged = errors.New("replication: diverged from the home")
	// errCollation: the home orders paths differently from this site's database, so a snapshot page's range of
	// paths would not be the same here: deleting by range could delete what the home holds.
	errCollation = errors.New("replication: the home's database orders paths differently from this site's " +
		"(another collation); use the same collation at both sites")
)

// puller is the state of the replica side on the node that runs it.
type puller struct {
	wake    chan struct{}
	leading atomic.Bool

	mu        sync.Mutex
	clients   map[int64]*client // by peer id
	retries   map[int64]*retryState
	retryNext map[string]bool // replicas an admin asked to retry now, by name
	gauges    map[int64]*gauge
	contact   map[string]time.Time // when each home last answered, by peer name
	infoAt    map[int64]time.Time
	selfName  map[int64]string // the name each home knows this site by (Info.Peer), by peer id
	oldNodes  map[string]int   // each home's nodes without the feed, by peer name
	localOld  int              // this site's live nodes that do not know replicas
	localAt   time.Time        // when localOld was counted
	reconcile map[int64]*reconcileState
	parkedAt  map[int64]time.Time
	confirmAt map[int64]time.Time // when to retry confirming each promotion to its old home, by repository id
	// settleTries counts the checks of each unsettled promotion of a replica (tell.go), by repository id; its next
	// check is due at confirmAt.
	settleTries map[int64]int
	// unreachable holds, for the current round of pulls (PullOnce), the peers a pull found unreachable, by peer id:
	// the round skips their other replicas, recording the same failure, rather than waiting out a timeout for each.
	unreachable map[int64]error
}

type retryState struct {
	attempts int
	next     time.Time
	seen     time.Time // the row's updated_at the puller last wrote or read
}

type gauge struct {
	peer, repository, state string
	lagEvents               int64
	oldest                  *time.Time
	divergence, kept        int64
}

type reconcileState struct {
	after   string
	repairs int
}

func newPuller() *puller {
	p := &puller{wake: make(chan struct{}, 1)}
	p.reset()
	return p
}

// reset forgets everything: the node stopped running the puller.
func (p *puller) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.clients {
		c.close()
	}
	p.clients, p.retries, p.retryNext = map[int64]*client{}, map[int64]*retryState{}, map[string]bool{}
	p.gauges, p.contact, p.infoAt, p.selfName = map[int64]*gauge{}, map[string]time.Time{}, map[int64]time.Time{}, map[int64]string{}
	p.oldNodes, p.reconcile, p.parkedAt = map[string]int{}, map[int64]*reconcileState{}, map[int64]time.Time{}
	p.confirmAt, p.settleTries = map[int64]time.Time{}, map[int64]int{}
}

func (p *puller) retryNow(name string) {
	p.mu.Lock()
	p.retryNext[name] = true
	p.mu.Unlock()
}

// KickPuller wakes the puller if it runs on this node and is idle.
func (s *Service) KickPuller() {
	select {
	case s.pull.wake <- struct{}{}:
	default:
	}
}

// Pulling reports whether this node runs the puller now.
func (s *Service) Pulling() bool { return s.pull.leading.Load() }

// RunPuller pulls every replica of this site whenever this node holds the cluster-wide puller lock, until ctx ends.
// Every node calls it; one holds the lock at a time, and another takes over when it stops or loses its session.
func (s *Service) RunPuller(ctx context.Context) {
	for ctx.Err() == nil {
		acquired, err := db.TryLock(ctx, s.pool, pullerLock, func(ctx context.Context, conn *pgxpool.Conn) error {
			s.pull.leading.Store(true)
			defer func() {
				s.pull.leading.Store(false)
				s.pull.reset()
			}()
			return s.pullLoop(ctx, conn)
		})
		if err != nil && ctx.Err() == nil {
			s.log.Warn("replication puller", "err", err)
		}
		wait := s.opts.LeaderRetry
		if acquired && err == nil {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// pullLoop pulls until ctx ends or the lock's connection fails. Beside it, promotionLoop confirms and settles
// promotions: their requests to a peer that does not answer must not hold up the pulls.
func (s *Service) pullLoop(ctx context.Context, conn *pgxpool.Conn) error {
	pctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { s.promotionLoop(pctx) })
	defer func() {
		stop()
		wg.Wait()
	}()
	for {
		if err := conn.Ping(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("the puller lock's connection: %w", err)
		}
		busy, err := s.PullOnce(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Warn("replication: list replicas", "err", err)
		}
		if busy && ctx.Err() == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-s.pull.wake:
		case <-time.After(s.opts.PullInterval):
		}
	}
}

// promotionLoop retries the confirmations of committed promotions to their old homes and checks unsettled
// promotions again (tell.go), every pullInterval, until ctx ends.
func (s *Service) promotionLoop(ctx context.Context) {
	for ctx.Err() == nil {
		s.confirmPromotions(ctx)
		s.settlePromotions(ctx)
		select {
		case <-ctx.Done():
		case <-time.After(s.opts.PullInterval):
		}
	}
}

// replicaRow is a replica as the puller reads it.
type replicaRow struct {
	repoID        int64
	name          string
	rp            *repo.Repository
	peer          peerConn
	sealedKey     string
	homeRepo      string
	homeUID       string
	state         string
	feedID        string
	epoch         int64
	cursor        int64
	backfillHead  *int64
	backfillAfter string
	lastSeq       *int64
	lastFP        string
	lagEvents     int64
	oldest        *time.Time
	reconciledAt  *time.Time
	updatedAt     time.Time
	// homeEpoch is the epoch of the home's repository last seen (0: none yet), homeFencedSeq the seq of the home's
	// fence (nil while it is not fenced).
	homeEpoch     int64
	homeFencedSeq *int64
	// divergence counts the open divergence, kept the paths whose replica version an admin kept.
	divergence, kept int64
}

func (s *Service) replicaRows(ctx context.Context) ([]*replicaRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT x.repository_id, r.name, p.id, p.name, coalesce(p.url, ''),
			coalesce(p.cert_sha256, ''), coalesce(p.ca_cert, ''), coalesce(p.sealed_key, ''), x.home_repository, coalesce(x.home_uid::text, ''),
			x.state, coalesce(x.feed_id::text, ''), coalesce(x.epoch, 0), x.cursor, x.backfill_head,
			coalesce(x.backfill_after, ''), x.last_seq, coalesce(x.last_fingerprint, ''), x.lag_events,
			x.oldest_unapplied_at, x.reconciled_at, x.updated_at, coalesce(x.home_epoch, 0), x.home_fenced_seq,
			`+divergenceCounts+`
		FROM replication_replicas x JOIN repositories r ON r.id = x.repository_id
		JOIN replication_peers p ON p.id = r.replication_home ORDER BY r.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*replicaRow, error) {
		var x replicaRow
		err := row.Scan(&x.repoID, &x.name, &x.peer.ID, &x.peer.Name, &x.peer.URL, &x.peer.Pin, &x.peer.CACert, &x.sealedKey,
			&x.homeRepo, &x.homeUID, &x.state, &x.feedID, &x.epoch, &x.cursor, &x.backfillHead, &x.backfillAfter,
			&x.lastSeq, &x.lastFP, &x.lagEvents, &x.oldest, &x.reconciledAt, &x.updatedAt, &x.homeEpoch,
			&x.homeFencedSeq, &x.divergence, &x.kept)
		return &x, err
	})
}

// PullOnce takes one step for every replica that is due: a page of its snapshot or of its feed (and of a reconcile),
// and reports whether any has more to do at once.
func (s *Service) PullOnce(ctx context.Context) (busy bool, err error) {
	rows, err := s.replicaRows(ctx)
	if err != nil {
		return false, err
	}
	p := s.pull
	p.mu.Lock()
	live := map[int64]bool{}
	for _, row := range rows {
		live[row.repoID] = true
	}
	for id := range p.gauges {
		if !live[id] {
			delete(p.gauges, id)
			delete(p.retries, id)
			delete(p.reconcile, id)
		}
	}
	p.unreachable = map[int64]error{}
	due := len(rows) > 0 && time.Since(p.localAt) >= infoInterval
	if due {
		p.localAt = time.Now()
	}
	p.mu.Unlock()
	if due {
		s.checkSite(ctx)
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return false, nil
		}
		more := s.step(ctx, row)
		busy = busy || more
	}
	return busy, nil
}

// checkSite counts this site's live nodes that do not know replicas, for the gauge, and logs them: they accept writes
// to replicas (a rolling upgrade from an earlier release, or a node of one started afterwards).
func (s *Service) checkSite(ctx context.Context) {
	old, err := system.NodesWithout(ctx, s.pool, system.FeatureReplica)
	if err != nil {
		s.log.Warn("replication: could not list the nodes that do not know replicas", "err", err)
		return
	}
	s.pull.mu.Lock()
	s.pull.localOld = len(old)
	s.pull.mu.Unlock()
	if len(old) > 0 {
		s.log.Error("replication: nodes of an earlier release serve, which do not know replicas and accept writes to "+
			"them; finish the upgrade", "nodes", strings.Join(old, ", "))
	}
}

// step pulls one replica once, if it is due, and records the outcome.
func (s *Service) step(ctx context.Context, row *replicaRow) bool {
	p := s.pull
	p.mu.Lock()
	rs := p.retries[row.repoID]
	if rs == nil {
		rs = &retryState{seen: row.updatedAt}
		p.retries[row.repoID] = rs
	}
	if p.retryNext[row.name] || !rs.seen.Equal(row.updatedAt) {
		// An admin acted on the replica, or its definition changed: try it now.
		delete(p.retryNext, row.name)
		rs.attempts, rs.next = 0, time.Time{}
		delete(p.parkedAt, row.repoID)
	}
	rs.seen = row.updatedAt
	due := time.Now().After(rs.next)
	p.mu.Unlock()
	s.setGauge(row)
	if row.state == StatePaused || row.state == StateDiverged || !due {
		return false
	}
	p.mu.Lock()
	down := p.unreachable[row.peer.ID]
	p.mu.Unlock()
	if down != nil {
		s.failed(ctx, row, rs, fmt.Errorf("peer %s did not answer another replica's pull just now, so this one was not "+
			"tried: %w", row.peer.Name, down))
		return false
	}
	var rp *repo.Repository
	rp, err := s.repos.Get(ctx, row.name)
	if err == nil && !rp.IsReplica() {
		return false // changed meanwhile
	}
	if err == nil {
		row.rp = rp
		var more bool
		if more, err = s.pullReplica(ctx, row); err == nil {
			p.mu.Lock()
			rs.attempts, rs.next, rs.seen = 0, time.Time{}, row.updatedAt
			p.mu.Unlock()
			s.setGauge(row)
			return more
		}
	}
	if errors.Is(err, errStale) || ctx.Err() != nil {
		return true
	}
	if s.peerDown(ctx, row, err) {
		p.mu.Lock()
		if p.unreachable == nil {
			p.unreachable = map[int64]error{}
		}
		p.unreachable[row.peer.ID] = err
		p.mu.Unlock()
	}
	s.failed(ctx, row, rs, err)
	return false
}

// peerDown reports whether a failed pull of a replica (err) shows that its peer cannot be reached at all, so that
// the peer's other replicas would fail the same way. A connection that could not be made is enough. A request that
// timed out or whose connection broke is confirmed with a probe of the peer's info, within peerTimeout: one
// repository's page may just be slow to come, and then the peer's other replicas are pulled as usual. A peer found
// down has its idle connections closed, so that the next request connects afresh (and fails to, while the link is
// cut) rather than waiting on a dead connection.
func (s *Service) peerDown(ctx context.Context, row *replicaRow, err error) bool {
	var (
		ue *url.Error
		oe *net.OpError
		pe *PeerError
	)
	if !errors.As(err, &ue) {
		return false
	}
	c, cerr := s.clientFor(row)
	if cerr != nil {
		return false
	}
	if !errors.As(ue.Err, &oe) || oe.Op != "dial" {
		if !ue.Timeout() && oe == nil {
			return false
		}
		pctx, cancel := context.WithTimeout(ctx, s.opts.PeerTimeout)
		_, perr := c.info(pctx)
		cancel()
		if perr == nil || errors.As(perr, &pe) || ctx.Err() != nil {
			return false // the peer answers
		}
	}
	c.close()
	return true
}

// save updates a replica's row with set (its arguments from $3), if nobody changed it since the puller read it.
func (s *Service) save(ctx context.Context, row *replicaRow, set string, args ...any) error {
	var at time.Time
	err := s.pool.QueryRow(ctx, `UPDATE replication_replicas SET `+set+`, updated_at = clock_timestamp()
		WHERE repository_id = $1 AND updated_at = $2 RETURNING updated_at`,
		append([]any{row.repoID, row.updatedAt}, args...)...).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return errStale
	}
	if err != nil {
		return err
	}
	row.updatedAt = at
	s.pull.mu.Lock()
	if rs := s.pull.retries[row.repoID]; rs != nil {
		rs.seen = at
	}
	s.pull.mu.Unlock()
	return nil
}

// failed records a failed pull: a refused cursor resyncs (or diverges), anything else backs off and, after
// StallAfter failures in a row, shows the replica as stalled.
func (s *Service) failed(ctx context.Context, row *replicaRow, rs *retryState, err error) {
	var pe *PeerError
	switch {
	case errors.As(err, &pe) && pe.resync():
		s.resync(ctx, row, pe.Code, err)
		return
	case errors.Is(err, errDiverged) || (errors.As(err, &pe) && pe.Code == CodeEpochSuperseded):
		if serr := s.save(ctx, row, "state = 'diverged', last_error = $3", err.Error()); serr == nil {
			row.state = StateDiverged
		}
		s.log.Error("replication: replica diverged from its home; resync it to go on", "repository", row.name,
			"peer", row.peer.Name, "err", err)
		s.setGauge(row)
		return
	}
	s.pull.mu.Lock()
	rs.attempts++
	wait := min(s.opts.PullInterval<<min(rs.attempts, 20), s.opts.MaxBackoff)
	rs.next = time.Now().Add(wait)
	// A link key that does not fit needs the operator: retrying cannot help, so the replica shows as stalled at once.
	stalled := rs.attempts >= s.opts.StallAfter || errors.Is(err, errLinkOpen) || errors.Is(err, errNoLinkKey)
	s.pull.mu.Unlock()
	state := row.state
	if stalled {
		state = StateStalled
	}
	if serr := s.save(ctx, row, "state = $3, last_error = $4", state, truncate(err.Error(), 1000)); serr == nil {
		row.state = state
	}
	s.setGauge(row)
	s.log.Warn("replication: pull failed", "repository", row.name, "peer", row.peer.Name, "attempts", rs.attempts,
		"retryIn", wait, "err", err)
}

// resync starts a replica again from a snapshot because its home refused its cursor (replication.autoResync), with
// an audit entry and a metric to alert on; without autoResync it stops as diverged.
func (s *Service) resync(ctx context.Context, row *replicaRow, reason string, cause error) {
	if reason == "" {
		reason = "feed_changed"
	}
	if !s.opts.AutoResync {
		msg := cause.Error() + "; resync it (stashyard admin replication resync " + row.name + ")"
		if err := s.save(ctx, row, "state = 'diverged', last_error = $3", truncate(msg, 1000)); err == nil {
			row.state = StateDiverged
		}
		s.log.Error("replication: the home refused the replica's cursor", "repository", row.name, "peer", row.peer.Name,
			"reason", reason, "err", cause)
		s.setGauge(row)
		return
	}
	if err := s.save(ctx, row, resyncSet+", last_error = $3", truncate("resyncing: "+cause.Error(), 1000)); err != nil {
		return
	}
	row.state, row.feedID, row.cursor, row.backfillHead, row.lastSeq = StateBackfill, "", 0, nil, nil
	s.pull.mu.Lock()
	delete(s.pull.reconcile, row.repoID)
	s.pull.mu.Unlock()
	metrics.ReplicationResyncs.WithLabelValues(reason).Inc()
	s.audit(ctx, audit.Entry{Actor: "system", Action: "replication.resync", Target: row.name, Success: true,
		Details: map[string]any{"peer": row.peer.Name, "reason": reason, "error": cause.Error()}})
	s.log.Warn("replication: the home refused the replica's cursor; resyncing from a snapshot", "repository", row.name,
		"peer", row.peer.Name, "reason", reason, "err", cause)
	s.setGauge(row)
}

func truncate(v string, n int) string {
	if len(v) <= n {
		return v
	}
	return v[:n]
}

// clientFor returns the client for a replica's home, made again when its connection settings change.
func (s *Service) clientFor(row *replicaRow) (*client, error) {
	if row.peer.URL == "" || row.sealedKey == "" {
		return nil, fmt.Errorf("peer %s has no url or replication key to pull with; set them (stashyard admin "+
			"replication update-peer %s -peer-url ... -key-file ...)", row.peer.Name, row.peer.Name)
	}
	secret, err := s.repos.Box().Open(row.sealedKey)
	if err != nil {
		return nil, fmt.Errorf("open the replication key of peer %s: %w", row.peer.Name, err)
	}
	conn := row.peer
	conn.Secret = secret
	s.pull.mu.Lock()
	defer s.pull.mu.Unlock()
	if c := s.pull.clients[conn.ID]; c != nil && c.conn == conn {
		return c, nil
	} else if c != nil {
		c.close()
	}
	c, err := newClient(conn, s.opts.ClientCert, s.blobs, s.opts.PeerTimeout)
	if err != nil {
		return nil, fmt.Errorf("peer %s: %w", conn.Name, err)
	}
	s.pull.clients[conn.ID] = c
	return c, nil
}

// pullReplica takes one step: a page of the snapshot while backfilling, else a page of the feed and, when it is
// due, a page of the reconcile. It reports whether there is more to do at once.
func (s *Service) pullReplica(ctx context.Context, row *replicaRow) (bool, error) {
	c, err := s.clientFor(row)
	if err != nil {
		return false, err
	}
	defer s.noteContact(row.peer.Name, c)
	if err := s.checkHome(ctx, c, row); err != nil {
		return false, err
	}
	if row.feedID == "" || row.backfillHead != nil {
		return s.backfill(ctx, c, row)
	}
	more, err := s.follow(ctx, c, row)
	if err != nil || more || row.state == StateDiverged {
		return more, err
	}
	if err := s.retryParked(ctx, c, row); err != nil {
		return false, err
	}
	return s.reconcileStep(ctx, c, row)
}

func (s *Service) noteContact(peer string, c *client) {
	at := c.lastContact.Load()
	if at == 0 {
		return
	}
	s.pull.mu.Lock()
	s.pull.contact[peer] = time.Unix(0, at)
	s.pull.mu.Unlock()
}

// checkHome asks a home for its info at most once per infoInterval: the name it knows this site by (for the link
// key), and whether any of its nodes runs a build that does not write the feed, which is shown in the status of
// every replica of the home and alerted on.
func (s *Service) checkHome(ctx context.Context, c *client, row *replicaRow) error {
	s.pull.mu.Lock()
	fresh := time.Since(s.pull.infoAt[row.peer.ID]) < infoInterval && s.pull.selfName[row.peer.ID] != ""
	s.pull.mu.Unlock()
	if fresh {
		return nil
	}
	in, err := c.info(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(in.Versions, Protocol) {
		return fmt.Errorf("%w: the home speaks replication protocol %v, this site %d", errVersion, in.Versions, Protocol)
	}
	warning := ""
	if len(in.NodesWithoutFeed) > 0 {
		warning = "nodes of the home run a build that does not write the replication feed (" +
			strings.Join(in.NodesWithoutFeed, ", ") + "): their changes reach this replica only through reconcile; " +
			"finish upgrading the home"
		s.log.Warn("replication: the home has nodes that do not write the feed", "peer", row.peer.Name,
			"nodes", in.NodesWithoutFeed)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE replication_replicas x SET home_warning = nullif($2, '')
		FROM repositories r WHERE r.id = x.repository_id AND r.replication_home = $1
		  AND x.home_warning IS DISTINCT FROM nullif($2, '')`, row.peer.ID, warning); err != nil {
		return err
	}
	s.pull.mu.Lock()
	s.pull.infoAt[row.peer.ID] = time.Now()
	s.pull.selfName[row.peer.ID] = in.Peer
	s.pull.oldNodes[row.peer.Name] = len(in.NodesWithoutFeed)
	s.pull.mu.Unlock()
	return nil
}

// backfill copies a page of the home's snapshot. The first page records the head H the snapshot starts at; once
// every page is copied, the replica follows the feed from H. Every page names the feed it belongs to, so a feed
// that restarts meanwhile ends the backfill early (410 feed_changed) instead of finishing against the old one.
func (s *Service) backfill(ctx context.Context, c *client, row *replicaRow) (bool, error) {
	rc := row.rp.Local.Replica
	if row.backfillHead == nil {
		page, err := c.snapshot(ctx, row.homeRepo, "", "", "", rc.Include, rc.Exclude, row.homeEpoch)
		if err != nil {
			return false, err
		}
		if err := s.checkEpoch(ctx, row, page.Repository); err != nil {
			return false, err
		}
		row.epoch = page.Epoch // the signing material must come from the snapshot's epoch
		if err := s.refreshHome(ctx, c, row, page.Repository.UID, page.FeedID); err != nil {
			return false, err
		}
		head := page.Head
		if err := s.save(ctx, row, `state = 'backfill', home_uid = $3::uuid, feed_id = $4::uuid, epoch = $5,
			backfill_head = $6, backfill_after = '', home_head = $6, last_contact_at = now(), last_error = NULL`,
			page.Repository.UID, page.FeedID, page.Epoch, head); err != nil {
			return false, err
		}
		row.homeUID, row.feedID, row.epoch, row.backfillHead, row.backfillAfter, row.state =
			page.Repository.UID, page.FeedID, page.Epoch, &head, "", StateBackfill
		s.log.Info("replication: backfilling a replica from its home's snapshot", "repository", row.name,
			"peer", row.peer.Name, "head", head)
		return s.backfillPage(ctx, c, row, page)
	}
	page, err := c.snapshot(ctx, row.homeRepo, row.homeUID, row.feedID, row.backfillAfter, rc.Include, rc.Exclude,
		row.homeEpoch)
	if err != nil {
		return false, err
	}
	if err := s.checkEpoch(ctx, row, page.Repository); err != nil {
		return false, err
	}
	return s.backfillPage(ctx, c, row, page)
}

func (s *Service) backfillPage(ctx context.Context, c *client, row *replicaRow, page *SnapshotPage) (bool, error) {
	if err := s.snapshotPage(ctx, c, row, page, nil); err != nil {
		return false, err
	}
	if page.More {
		if err := s.save(ctx, row, "backfill_after = $3, last_contact_at = now()", page.Next); err != nil {
			return false, err
		}
		row.backfillAfter = page.Next
		return true, nil
	}
	head := *row.backfillHead
	if err := s.save(ctx, row, `state = 'live', cursor = $3, backfill_head = NULL, backfill_after = NULL,
		last_seq = NULL, last_fingerprint = NULL, reconciled_at = now(), last_applied_at = now(), lag_events = 0,
		oldest_unapplied_at = NULL, last_contact_at = now(), last_error = NULL`, head); err != nil {
		return false, err
	}
	row.state, row.cursor, row.backfillHead, row.lastSeq, row.lastFP, row.lagEvents, row.oldest =
		StateLive, head, nil, nil, "", 0, nil
	now := time.Now()
	row.reconciledAt = &now
	s.log.Info("replication: replica backfilled; following the feed", "repository", row.name, "peer", row.peer.Name,
		"cursor", head)
	return true, nil
}

// follow applies a page of the home's feed, in feed order, with the page's blobs fetched in parallel first. Events
// are hints: each path's current record at the home is what the replica converges to.
func (s *Service) follow(ctx context.Context, c *client, row *replicaRow) (bool, error) {
	rc := row.rp.Local.Replica
	args := feedArgs{uid: row.homeUID, feedID: row.feedID, after: row.cursor, include: rc.Include, exclude: rc.Exclude,
		epoch: row.homeEpoch}
	if row.lastSeq != nil {
		args.last, args.fingerprint = *row.lastSeq, row.lastFP
	}
	page, err := c.feed(ctx, row.homeRepo, args)
	if err != nil {
		return false, err
	}
	if page.FeedID != row.feedID {
		return false, &PeerError{Status: 410, Code: CodeFeedChanged, Message: "the home's feed is " + page.FeedID +
			", not " + row.feedID}
	}
	if page.Epoch < row.epoch {
		return false, fmt.Errorf("%w: the home's epoch went back from %d to %d", errDiverged, row.epoch, page.Epoch)
	}
	if err := s.checkEpoch(ctx, row, page.Repository); err != nil {
		return false, err
	}
	for _, ev := range page.Events {
		if !slices.Contains(Events, ev.Type) {
			return false, fmt.Errorf("%w: the home sent an event of type %q; upgrade this site", errVersion, ev.Type)
		}
	}
	var wants []want
	for _, ev := range page.Events {
		if ev.Type == EventPut && ev.Size != nil {
			wants = append(wants, want{digest: ev.Digest, size: *ev.Size})
		}
	}
	pre := s.prefetch(ctx, c, row, wants)
	defer pre.discard(ctx)
	lastSeq, lastFP := row.lastSeq, row.lastFP
	signing := false
	for _, ev := range page.Events {
		switch ev.Type {
		case EventRepositoryUpdate:
			if err := s.refreshHome(ctx, c, row, row.homeUID, row.feedID); err != nil {
				return false, err
			}
		case EventRepositoryDelete:
			return false, fmt.Errorf("%w: the home deleted repository %s", errDiverged, row.homeRepo)
		default:
			if err := s.convergePath(ctx, c, row, ev.Path, &ev, pre, &signing); err != nil {
				return false, err
			}
		}
		seq := ev.Seq
		lastSeq, lastFP = &seq, Fingerprint(ev.Path, ev.Digest)
	}
	applied := "last_applied_at"
	if len(page.Events) > 0 {
		applied = "now()"
	}
	if err := s.save(ctx, row, `state = 'live', cursor = $3, home_head = $4, epoch = $5, last_seq = $6,
		last_fingerprint = nullif($7, ''), lag_events = $8, oldest_unapplied_at = $9, last_contact_at = now(),
		last_applied_at = `+applied+`, last_error = NULL`,
		page.Next, page.Head, page.Epoch, lastSeq, lastFP, page.Remaining, page.OldestRemaining); err != nil {
		return false, err
	}
	row.state, row.cursor, row.epoch, row.lastSeq, row.lastFP, row.lagEvents, row.oldest =
		StateLive, page.Next, page.Epoch, lastSeq, lastFP, page.Remaining, page.OldestRemaining
	return page.More, nil
}

// reconcileStep compares a page of the home's snapshot with the replica and repairs what differs, when a reconcile
// is due (replication.reconcileInterval) or under way: what a missed feed row would leave behind (a home node of an
// earlier release writes none), or anything else that drifted.
func (s *Service) reconcileStep(ctx context.Context, c *client, row *replicaRow) (bool, error) {
	s.pull.mu.Lock()
	rs := s.pull.reconcile[row.repoID]
	s.pull.mu.Unlock()
	if rs == nil {
		if s.opts.ReconcileInterval <= 0 || (row.reconciledAt != nil && time.Since(*row.reconciledAt) < s.opts.ReconcileInterval) {
			return false, nil
		}
		rs = &reconcileState{}
	}
	rc := row.rp.Local.Replica
	page, err := c.snapshot(ctx, row.homeRepo, row.homeUID, row.feedID, rs.after, rc.Include, rc.Exclude, row.homeEpoch)
	if err != nil {
		return false, err
	}
	if err := s.checkEpoch(ctx, row, page.Repository); err != nil {
		return false, err
	}
	if rs.after == "" {
		if err := s.refreshHome(ctx, c, row, row.homeUID, row.feedID); err != nil {
			return false, err
		}
	}
	if err := s.snapshotPage(ctx, c, row, page, &rs.repairs); err != nil {
		return false, err
	}
	s.pull.mu.Lock()
	defer s.pull.mu.Unlock()
	if page.More {
		rs.after = page.Next
		s.pull.reconcile[row.repoID] = rs
		return true, nil
	}
	delete(s.pull.reconcile, row.repoID)
	if _, err := s.pool.Exec(ctx, "UPDATE replication_replicas SET reconciled_at = now() WHERE repository_id = $1",
		row.repoID); err != nil {
		return false, err
	}
	now := time.Now()
	row.reconciledAt = &now
	if rs.repairs > 0 {
		s.log.Warn("replication: reconcile repaired what the feed had not", "repository", row.name,
			"peer", row.peer.Name, "repairs", rs.repairs)
	}
	return false, nil
}

// snapshotPage converges the replica to a page of the home's snapshot: each record, and the deletion of the
// replica's paths in the page's range that the home does not list. repairs, if set, counts what changed.
func (s *Service) snapshotPage(ctx context.Context, c *client, row *replicaRow, page *SnapshotPage, repairs *int) error {
	if page.FeedID != "" && page.FeedID != row.feedID && row.feedID != "" {
		return &PeerError{Status: 410, Code: CodeFeedChanged, Message: "the home's feed is " + page.FeedID +
			", not " + row.feedID}
	}
	order := []string{}
	if page.After != "" {
		order = append(order, page.After)
	}
	for _, r := range page.Records {
		order = append(order, r.Path)
	}
	if page.Next != "" && (len(order) == 0 || order[len(order)-1] != page.Next) {
		order = append(order, page.Next)
	}
	if err := s.sameOrder(ctx, order); err != nil {
		return err
	}
	var wants []want
	for _, r := range page.Records {
		wants = append(wants, want{digest: r.Digest, size: r.Size})
	}
	pre := s.prefetch(ctx, c, row, wants)
	defer pre.discard(ctx)
	home := map[string]bool{}
	signing := false
	for _, r := range page.Records {
		home[r.Path] = true
		res, err := s.convergeRecord(ctx, c, row, r, nil, pre, &signing)
		if err != nil {
			return err
		}
		if repairs != nil && res != resultUnchanged {
			*repairs++
		}
	}
	// The replica's paths in the page's range (to the end, on the last page) that the home does not list.
	exempt := replicaOnly(row.rp.Format)
	after := page.After
	for {
		rows, err := s.pool.Query(ctx, `SELECT path FROM artifacts WHERE repository_id = $1 AND path > $2
			AND ($3 OR path <= $4) ORDER BY path LIMIT $5`, row.repoID, after, !page.More, page.Next, localPage)
		if err != nil {
			return err
		}
		paths, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, p := range paths {
			if home[p] || exempt[p] {
				continue
			}
			res, err := s.applyDelete(ctx, row, p, nil)
			if err != nil {
				return err
			}
			if repairs != nil && res != resultUnchanged {
				*repairs++
			}
		}
		if len(paths) < localPage {
			return nil
		}
		after = paths[len(paths)-1]
	}
}

// sameOrder checks that this site's database orders the home's paths as the home did: a page's range of paths is
// then the same at both sites. Paths at the home lie in the same page's range at both, so no path the home holds is
// deleted for being missing from a page.
func (s *Service) sameOrder(ctx context.Context, paths []string) error {
	if len(paths) < 2 {
		return nil
	}
	var ok bool
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(bool_and(p < n), true) FROM (
			SELECT p, lead(p) OVER (ORDER BY i) AS n FROM unnest($1::text[]) WITH ORDINALITY AS t(p, i)) x
		WHERE n IS NOT NULL`, paths).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errCollation
	}
	return nil
}

// Results of converging a path.
const (
	resultApplied   = "applied"
	resultDeleted   = "deleted"
	resultUnchanged = "unchanged"
	resultParked    = "parked"
	resultFailed    = "failed"
	// resultKept: an admin kept the replica's version of the path, and the home still holds what it held then.
	resultKept = "kept"
)

// convergePath makes the replica's path what the home holds now: the home's current record, or none.
func (s *Service) convergePath(ctx context.Context, c *client, row *replicaRow, path string, ev *Event,
	pre *prefetched, signing *bool) error {
	if sealedFiles(row.rp.Format)[path] {
		// An event for a sealed file, such as a signing key the home made after the backfill: the replica's own copy
		// comes from the home's signing material. Until it is copied, the cursor holds.
		return s.refreshSigningOnce(ctx, c, row, signing)
	}
	doc, err := c.record(ctx, row.homeRepo, row.homeUID, path)
	if err != nil {
		return err
	}
	if doc.Record == nil {
		_, err = s.applyDelete(ctx, row, path, ev)
		return err
	}
	_, err = s.convergeRecord(ctx, c, row, doc.Record, ev, pre, signing)
	return err
}

// convergeRecord makes the replica's artifact at the record's path what the home holds: content (fetched and
// verified against its digest and size unless already stored), metadata, properties, legal hold and timestamps. A
// hold placed at the replica parks the change as divergence instead; so does content that does not match its digest,
// which is never committed.
func (s *Service) convergeRecord(ctx context.Context, c *client, row *replicaRow, rec *Record, ev *Event,
	pre *prefetched, signing *bool) (res string, err error) {
	defer func() {
		if err != nil {
			res = resultFailed
		}
		metrics.ReplicationApplied.WithLabelValues(res).Inc()
	}()
	if sealedFiles(row.rp.Format)[rec.Path] {
		return resultUnchanged, s.refreshSigningOnce(ctx, c, row, signing)
	}
	local, err := s.artifacts.Get(ctx, row.repoID, rec.Path)
	if errors.Is(err, artifact.ErrNotFound) {
		local, err = nil, nil
	}
	if err != nil {
		return "", err
	}
	// Checked again under the artifact's row lock by Apply, which a hold placed after this check refuses.
	localHold, err := s.artifacts.LocalHold(ctx, row.repoID, rec.Path)
	if err != nil {
		return "", err
	}
	if local != nil {
		same, err := s.same(ctx, local, rec, localHold)
		if err != nil {
			return "", err
		}
		if same {
			return resultUnchanged, s.resolveParked(ctx, row.repoID, rec.Path)
		}
	}
	localDigest := ""
	if local != nil {
		localDigest = local.Digest
	}
	// Checked again in the transaction that applies the change (convergeCheck).
	if kept, err := kept(ctx, s.pool, row.repoID, rec.Path, rec.Digest, localDigest); err != nil || kept {
		return resultKept, err
	}
	if blocked, err := blocked(ctx, s.pool, row.repoID, rec.Path, rec.Digest); err != nil || blocked {
		return resultParked, err
	}
	if localHold {
		return resultParked, s.park(ctx, row, rec.Path, DivergenceHeld, ev, rec.Digest, localDigest)
	}
	var u *blob.Upload
	if ok, err := s.blobs.Exists(ctx, rec.Digest); err != nil {
		return "", err
	} else if !ok {
		if u, err = pre.take(ctx, c, row, rec.Digest, rec.Size); err != nil {
			if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
				metrics.ReplicationDigestMismatch.Inc()
				s.log.Error("replication: content from the home does not match its digest; not committed",
					"repository", row.name, "peer", row.peer.Name, "path", rec.Path, "digest", rec.Digest, "err", err)
				return resultParked, s.park(ctx, row, rec.Path, DivergenceDigestMismatch, ev, rec.Digest, localDigest)
			}
			return "", err
		}
	}
	var pkg *artifact.Package
	if rec.PURL != "" || len(rec.Licenses) > 0 || rec.PublishedAt != nil {
		pkg = &artifact.Package{PURL: rec.PURL, Licenses: rec.Licenses, PublishedAt: rec.PublishedAt}
	}
	_, _, err = s.artifacts.Apply(ctx, row.repoID, rec.Path, rec.Digest, u, artifact.Replicated{
		ContentType: rec.ContentType, Metadata: rec.Metadata, Package: pkg, UploadedBy: rec.UploadedBy,
		CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt, LegalHold: rec.LegalHold, Properties: rec.Properties,
	}, artifact.ApplyOptions{ReleaseHold: true, Check: s.convergeCheck(row.repoID, rec.Path, rec.Digest)})
	switch {
	case errors.Is(err, errPathKept):
		return resultKept, nil
	case errors.Is(err, errPathParked):
		// Parked since the look above: record what the home holds, which the refused transaction did not.
		_, err = blocked(ctx, s.pool, row.repoID, rec.Path, rec.Digest)
		return resultParked, err
	case errors.Is(err, artifact.ErrInRelease):
		return resultParked, s.park(ctx, row, rec.Path, DivergenceInRelease, ev, rec.Digest, localDigest)
	case errors.Is(err, artifact.ErrHeld):
		// A hold placed at the replica between the check and the change (ErrLocalHold).
		return resultParked, s.park(ctx, row, rec.Path, DivergenceHeld, ev, rec.Digest, localDigest)
	case err != nil:
		return "", err
	}
	return resultApplied, s.resolveParked(ctx, row.repoID, rec.Path)
}

// applyDelete deletes the replica's path as its home did, into the trash (replication.trashRetention), unless a
// hold placed at the replica or a release there keeps it, which parks the deletion as divergence.
func (s *Service) applyDelete(ctx context.Context, row *replicaRow, path string, ev *Event) (res string, err error) {
	defer func() {
		if err != nil {
			res = resultFailed
		}
		metrics.ReplicationApplied.WithLabelValues(res).Inc()
	}()
	local, err := s.artifacts.Get(ctx, row.repoID, path)
	switch {
	case errors.Is(err, artifact.ErrNotFound):
		// Nothing here either: whatever was parked for the path agrees with the home now.
		return resultUnchanged, s.resolveParked(ctx, row.repoID, path)
	case err != nil:
		return "", err
	}
	if kept, err := kept(ctx, s.pool, row.repoID, path, "", local.Digest); err != nil || kept {
		return resultKept, err
	}
	if blocked, err := blocked(ctx, s.pool, row.repoID, path, ""); err != nil || blocked {
		return resultParked, err
	}
	deleted, err := s.artifacts.ApplyDelete(ctx, row.repoID, path, s.opts.TrashRetention, "replication:"+row.peer.Name,
		artifact.ApplyOptions{ReleaseHold: true, Check: s.convergeCheck(row.repoID, path, "")})
	switch {
	case errors.Is(err, errPathKept):
		return resultKept, nil
	case errors.Is(err, errPathParked):
		_, err = blocked(ctx, s.pool, row.repoID, path, "")
		return resultParked, err
	case errors.Is(err, artifact.ErrInRelease):
		return resultParked, s.park(ctx, row, path, DivergenceInRelease, ev, "", "")
	case errors.Is(err, artifact.ErrHeld):
		return resultParked, s.park(ctx, row, path, DivergenceHeld, ev, "", "")
	case err != nil:
		return "", err
	}
	if !deleted {
		return resultUnchanged, s.resolveParked(ctx, row.repoID, path)
	}
	return resultDeleted, s.resolveParked(ctx, row.repoID, path)
}

// same reports whether the replica's artifact is what the home's record describes. With a hold placed at the
// replica, the hold itself is not compared.
func (s *Service) same(ctx context.Context, a *artifact.Artifact, rec *Record, ignoreHold bool) (bool, error) {
	if a.Digest != rec.Digest || a.Size != rec.Size || a.ContentType != rec.ContentType || a.PURL != rec.PURL ||
		a.UploadedBy != rec.UploadedBy || !slices.Equal(a.Licenses, rec.Licenses) ||
		!a.CreatedAt.Equal(rec.CreatedAt) || !a.UpdatedAt.Equal(rec.UpdatedAt) ||
		(!ignoreHold && a.LegalHold != rec.LegalHold) || !sameTime(a.PublishedAt, rec.PublishedAt) ||
		!sameJSON(a.Metadata, rec.Metadata) {
		return false, nil
	}
	props, err := s.artifacts.Properties(ctx, a.ID)
	if err != nil {
		return false, err
	}
	if rec.Properties == nil {
		return len(props) == 0, nil
	}
	return maps.Equal(props, rec.Properties), nil
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

func sameJSON(a, b json.RawMessage) bool {
	norm := func(m json.RawMessage) string {
		if len(m) == 0 {
			return "{}"
		}
		var v any
		if json.Unmarshal(m, &v) != nil {
			return string(m)
		}
		out, _ := json.Marshal(v)
		return string(out)
	}
	return norm(a) == norm(b)
}

// park records a change the replica did not apply as divergence, once per path, reason and home digest.
func (s *Service) park(ctx context.Context, row *replicaRow, path, reason string, ev *Event, homeDigest, localDigest string) error {
	var seq *int64
	if ev != nil {
		seq = &ev.Seq
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, home_seq,
			home_digest, local_digest)
		SELECT $1, $2, $3, $4, nullif($5, ''), nullif($6, '') WHERE NOT EXISTS (SELECT 1 FROM replication_divergence
			WHERE repository_id = $1 AND path = $2 AND reason = $3 AND home_digest IS NOT DISTINCT FROM nullif($5, '')
			  AND resolved_at IS NULL)`, row.repoID, path, reason, seq, homeDigest, localDigest)
	if err == nil && tag.RowsAffected() > 0 {
		s.log.Warn("replication: a change of the home was not applied; it is listed as divergence", "repository",
			row.name, "path", path, "reason", reason)
	}
	return err
}

// resolveParked closes what was parked for a path once the replica holds what its home holds, and ends a kept
// replica version of it: the path follows the home again.
func (s *Service) resolveParked(ctx context.Context, repoID int64, path string) error {
	_, err := s.pool.Exec(ctx, `UPDATE replication_divergence SET resolved_at = coalesce(resolved_at, now()),
			resolved_by = coalesce(resolved_by, 'replication'),
			details = CASE WHEN resolution = 'replica' THEN details || '{"superseded": true}' ELSE details END
		WHERE repository_id = $1 AND path = $2 AND reason <> $3
		  AND (resolved_at IS NULL OR (resolution = 'replica' AND NOT details ? 'superseded'))`,
		repoID, path, DivergenceLocalHold)
	return err
}

// retryParked converges again, at most once per parkedInterval, the paths whose changes were parked and are no
// longer held at the replica (a released hold, a deleted release, content that did not verify).
func (s *Service) retryParked(ctx context.Context, c *client, row *replicaRow) error {
	s.pull.mu.Lock()
	due := time.Since(s.pull.parkedAt[row.repoID]) >= parkedInterval
	if due {
		s.pull.parkedAt[row.repoID] = time.Now()
	}
	s.pull.mu.Unlock()
	if !due {
		return nil
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT d.path FROM replication_divergence d
		WHERE d.repository_id = $1 AND d.resolved_at IS NULL AND d.reason <> $2
		  AND NOT EXISTS (SELECT 1 FROM replication_divergence h WHERE h.repository_id = d.repository_id
			AND h.path = d.path AND h.reason = $2 AND h.resolved_at IS NULL)
		ORDER BY d.path LIMIT $3`, row.repoID, DivergenceLocalHold, parkedBatch)
	if err != nil {
		return err
	}
	paths, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	signing := false
	for _, p := range paths {
		if err := s.convergePath(ctx, c, row, p, nil, nil, &signing); err != nil {
			return err
		}
	}
	return nil
}

// want is a blob a page needs.
type want struct {
	digest string
	size   int64
}

// prefetched holds the blobs a page's records need, fetched in parallel before they are applied in order.
type prefetched struct {
	mu      sync.Mutex
	uploads map[string]*blob.Upload
	errs    map[string]error
}

// prefetch fetches the blobs of wants that are not stored here yet, s.opts.Prefetch at a time.
func (s *Service) prefetch(ctx context.Context, c *client, row *replicaRow, wants []want) *prefetched {
	pre := &prefetched{uploads: map[string]*blob.Upload{}, errs: map[string]error{}}
	seen := map[string]bool{}
	var todo []want
	for _, w := range wants {
		if seen[w.digest] || !blob.ValidDigest(w.digest) {
			continue
		}
		seen[w.digest] = true
		if ok, err := s.blobs.Exists(ctx, w.digest); err == nil && !ok {
			todo = append(todo, w)
		}
	}
	sem := make(chan struct{}, s.opts.Prefetch)
	var wg sync.WaitGroup
	for _, w := range todo {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			u, err := c.blob(ctx, row.homeRepo, row.homeUID, w.digest, w.size)
			pre.mu.Lock()
			defer pre.mu.Unlock()
			if err != nil {
				pre.errs[w.digest] = err
				return
			}
			pre.uploads[w.digest] = u
		})
	}
	wg.Wait()
	return pre
}

// take returns the prefetched upload of digest, or fetches it now. A prefetch error is returned only for content
// that did not verify; anything else is tried again here.
func (pre *prefetched) take(ctx context.Context, c *client, row *replicaRow, digest string, size int64) (*blob.Upload, error) {
	if pre != nil {
		pre.mu.Lock()
		u, err := pre.uploads[digest], pre.errs[digest]
		delete(pre.uploads, digest)
		delete(pre.errs, digest)
		pre.mu.Unlock()
		if u != nil {
			return u, nil
		}
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return nil, err
		}
	}
	return c.blob(ctx, row.homeRepo, row.homeUID, digest, size)
}

func (pre *prefetched) discard(ctx context.Context) {
	if pre == nil {
		return
	}
	pre.mu.Lock()
	defer pre.mu.Unlock()
	for d, u := range pre.uploads {
		u.Discard(ctx)
		delete(pre.uploads, d)
	}
}

// sealedFiles are the paths a format keeps sealed with the secrets key (format.Sealer): they cross sites through the
// signing material, never as artifacts.
func sealedFiles(formatName string) map[string]bool {
	out := map[string]bool{}
	if f, ok := format.Lookup(formatName); ok {
		if sl, ok := f.(format.Sealer); ok {
			for _, sf := range sl.SealedFiles() {
				out[sf.Path] = true
			}
		}
	}
	return out
}

// replicaOnly are the paths a replica keeps of its own, which the home does not list: the sealed files.
func replicaOnly(formatName string) map[string]bool { return sealedFiles(formatName) }

// homeDefinition is what shapes serving in a home's repository definition (RepositoryDoc.Definition).
type homeDefinition struct {
	Description string `json:"description"`
	Local       *struct {
		AllowOverwrite bool                 `json:"allowOverwrite"`
		OverwriteRules []repo.OverwriteRule `json:"overwriteRules"`
		MaxUploadSize  int64                `json:"maxUploadSize"`
		VersionPolicy  string               `json:"versionPolicy"`
		Distribution   string               `json:"distribution"`
	} `json:"local"`
}

// refreshHome reads the repository's definition at the home and copies what shapes serving (shown read-only at the
// replica), then its signing material.
func (s *Service) refreshHome(ctx context.Context, c *client, row *replicaRow, uid, feedID string) error {
	doc, err := c.repository(ctx, row.homeRepo, uid)
	if err != nil {
		return err
	}
	if doc.Format != row.rp.Format || doc.Kind != string(repo.Local) {
		return fmt.Errorf("the home's repository %s is a %s %s repository; this replica is %s", row.homeRepo, doc.Kind,
			doc.Format, row.rp.Format)
	}
	var def homeDefinition
	if err := json.Unmarshal(doc.Definition, &def); err != nil {
		return fmt.Errorf("the home's repository definition: %w", err)
	}
	if def.Local != nil {
		next := row.rp.Clone()
		l := next.Local
		next.Description = def.Description
		l.AllowOverwrite, l.OverwriteRules, l.MaxUploadSize = def.Local.AllowOverwrite, def.Local.OverwriteRules, def.Local.MaxUploadSize
		l.VersionPolicy, l.Distribution = def.Local.VersionPolicy, def.Local.Distribution
		a, _ := json.Marshal(row.rp)
		b, _ := json.Marshal(next)
		if !bytes.Equal(a, b) {
			updated, err := s.repos.UpdateFromHome(ctx, row.name, next)
			if err != nil {
				return fmt.Errorf("copy the home's definition of %s: %w", row.homeRepo, err)
			}
			row.rp = updated
		}
	}
	return s.refreshSigning(ctx, c, row, uid, feedID)
}

// refreshSigning copies the home's signing material: each value opened with the link key and sealed again with this
// site's secrets key, into the format's sealed files, so the replica signs exactly as its home does.
func (s *Service) refreshSigning(ctx context.Context, c *client, row *replicaRow, uid, feedID string) error {
	f, ok := format.Lookup(row.rp.Format)
	if !ok {
		return nil
	}
	_, seeds := f.(format.Seeder)
	files := sealedFiles(row.rp.Format)
	if !seeds && len(files) == 0 {
		return nil
	}
	box := s.repos.Box()
	if !box.Enabled() {
		return errors.New("replicating signing keys needs a secrets key (secrets.key) at this site")
	}
	doc, err := c.signing(ctx, row.homeRepo, uid, feedID)
	if err != nil {
		return err
	}
	if doc.FeedID != feedID || (row.epoch != 0 && doc.Epoch != row.epoch) {
		return &PeerError{Status: http.StatusGone, Code: CodeFeedChanged, Message: fmt.Sprintf(
			"the home served signing material of feed %s epoch %d, not feed %s epoch %d", doc.FeedID, doc.Epoch,
			feedID, row.epoch)}
	}
	if len(doc.Material) == 0 {
		return nil
	}
	opened, err := s.openMaterial(ctx, row, uid, doc)
	if err != nil {
		return err
	}
	for i, m := range doc.Material {
		plain := opened[i]
		var path string
		switch {
		case m.Kind == MaterialSeed && seeds:
			path = f.(format.Seeder).SeedFile().Path
			plain = []byte(format.MarshalSigningSeed(&format.SigningSeed{Seed: plain, HomeID: doc.HomeID,
				Name: doc.Repository.Name, CreatedAt: doc.CreatedAt}))
		case m.Kind == MaterialFile && files[m.Path]:
			path = m.Path
		default:
			return fmt.Errorf("%w: the home sent signing material of kind %q for %q", errVersion, m.Kind, m.Path)
		}
		if err := s.storeSealed(ctx, row, f, path, string(plain)); err != nil {
			return err
		}
	}
	return nil
}

// refreshSigningOnce copies the home's signing material for a sealed file (refreshSigning), once per page of changes:
// the material holds every sealed file of the repository. A sealed file crosses sealed with the link key, and is
// sealed again here, so its bytes differ from the home's and it is never compared or fetched as an artifact.
func (s *Service) refreshSigningOnce(ctx context.Context, c *client, row *replicaRow, done *bool) error {
	if *done {
		return nil
	}
	if err := s.refreshSigning(ctx, c, row, row.homeUID, row.feedID); err != nil {
		return err
	}
	*done = true
	return nil
}

// errNoLinkKey means this site holds no link key for a peer whose repositories it replicates.
var errNoLinkKey = errors.New("no link key to open the home's signing material with")

// openMaterial opens the home's signing material with the link key this site holds for the peer, or else with the
// next one during a rotation, which then becomes the current one. Material that opens with neither fails the pull
// (errLinkOpen): the replica backs off and stalls, and stashyard_replication_link_key_failures_total counts it.
func (s *Service) openMaterial(ctx context.Context, row *replicaRow, uid string, doc *SigningDoc) ([][]byte, error) {
	var cur, next string
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(sealed_link_key, ''), coalesce(sealed_next_link_key, '')
		FROM replication_peers WHERE id = $1`, row.peer.ID).Scan(&cur, &next); err != nil {
		return nil, err
	}
	if cur == "" && next == "" {
		metrics.ReplicationLinkKeyFailures.WithLabelValues(row.peer.Name).Inc()
		return nil, fmt.Errorf("%w: peer %s; enter the link key it showed for this site (stashyard admin replication "+
			"link-key %s -link-key-file ...)", errNoLinkKey, row.peer.Name, row.peer.Name)
	}
	box := s.repos.Box()
	try := func(sealed string) ([][]byte, error) {
		if sealed == "" {
			return nil, errLinkOpen
		}
		link, err := box.Open(sealed)
		if err != nil {
			return nil, fmt.Errorf("open the link key of peer %s: %w", row.peer.Name, err)
		}
		key, err := sealKey(link, doc.FeedID)
		if err != nil {
			return nil, err
		}
		out := make([][]byte, len(doc.Material))
		for i, m := range doc.Material {
			if out[i], err = openLink(key, sealAAD(uid, m.Kind, m.Path, doc.Epoch, doc.identity()), m.Sealed); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	out, err := try(cur)
	if errors.Is(err, errLinkOpen) && next != "" {
		if out, err = try(next); err == nil {
			s.promoteLinkKey(ctx, row.peer.ID, row.peer.Name, next)
		}
	}
	if errors.Is(err, errLinkOpen) {
		metrics.ReplicationLinkKeyFailures.WithLabelValues(row.peer.Name).Inc()
	}
	return out, err
}

// promoteLinkKey makes a replica's next link key the current one, once the home seals with it, unless the keys
// changed meanwhile.
func (s *Service) promoteLinkKey(ctx context.Context, peerID int64, peer, next string) {
	tag, err := s.pool.Exec(ctx, `UPDATE replication_peers SET sealed_link_key = sealed_next_link_key,
		sealed_next_link_key = NULL, updated_at = now() WHERE id = $1 AND sealed_next_link_key = $2`, peerID, next)
	if err != nil {
		s.log.Warn("replication: could not make the next link key current", "peer", peer, "err", err)
		return
	}
	if tag.RowsAffected() > 0 {
		s.audit(ctx, audit.Entry{Actor: "system", Action: "replication.link_key.finish", Target: peer, Success: true,
			Details: map[string]any{"reason": "the home seals with the next link key"}})
		s.log.Info("replication: the home seals with the next link key; it is now the current one", "peer", peer)
	}
}

// storeSealed stores plain sealed with this site's secrets key at path, under the lock writers of the sealed file
// hold, unless it holds that already.
func (s *Service) storeSealed(ctx context.Context, row *replicaRow, f format.Format, path, plain string) error {
	box := s.repos.Box()
	var lock []string
	if sl, ok := f.(format.Sealer); ok {
		for _, sf := range sl.SealedFiles() {
			if sf.Path == path {
				lock = sf.Lock(row.name)
			}
		}
	}
	return db.WithLock(ctx, s.pool, db.LockKey(lock...), func(ctx context.Context, conn *pgxpool.Conn) error {
		arts := s.artifacts.With(conn)
		if a, err := arts.Get(ctx, row.repoID, path); err == nil {
			rc, err := s.blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
			if err == nil {
				b, rerr := readAll(rc, maxSealedFile)
				if rerr == nil {
					if cur, oerr := box.Open(string(b)); oerr == nil && cur == plain {
						return nil
					}
				}
			}
		} else if !errors.Is(err, artifact.ErrNotFound) {
			return err
		}
		sealed, err := box.Seal(plain)
		if err != nil {
			return err
		}
		u, err := s.blobs.Ingest(ctx, strings.NewReader(sealed), blob.Expect{Size: int64(len(sealed))})
		if err != nil {
			return err
		}
		_, err = arts.Put(ctx, row.repoID, path, u, artifact.PutOptions{ContentType: "application/octet-stream",
			Overwrite: true, Internal: true, UploadedBy: "replication:" + row.peer.Name})
		if err == nil {
			s.log.Info("replication: copied the home's signing material", "repository", row.name, "path", path)
		}
		return err
	})
}

func readAll(rc io.ReadCloser, limit int64) ([]byte, error) {
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}
