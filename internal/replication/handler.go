// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/system"
)

// Response headers of the replication API. Every authenticated response carries the protocol version and the
// feed's identity and epoch, so a peer can tell at once that it is talking to another feed than before.
const (
	HeaderProtocol = "Stashyard-Replication-Protocol"
	HeaderFeedID   = "Stashyard-Replication-Feed-Id"
	HeaderEpoch    = "Stashyard-Replication-Epoch"
)

// Page limits.
const (
	maxFeedPage     = 1000
	maxSnapshotPage = 500
)

// Error codes of the replication API, in the code field of an error body.
const (
	// CodeCursorExpired: rows after the cursor were deleted by retention before this cursor read them. The peer
	// resyncs from a snapshot.
	CodeCursorExpired = "cursor_expired"
	// CodeCursorAhead: the cursor is past the feed's head: the peer's cursor is from another feed, or this feed
	// was restored from an older backup. The peer marks the repository diverged.
	CodeCursorAhead = "cursor_ahead"
	// CodeSnapshotRequired: the peer has no cursor in the repository's feed: it never started one with a snapshot,
	// or lost the repository since (its grant ended, or the peer was deleted). The peer starts with a snapshot.
	CodeSnapshotRequired = "snapshot_required"
	// CodeRepositoryReplaced: the repository of that name is not the one with the uid asked for: it was deleted and
	// another created under its name. The peer treats the one it followed as deleted.
	CodeRepositoryReplaced = "repository_replaced"
	// CodeNotFound: no such repository granted to the peer, or no artifact at the path.
	CodeNotFound = "not_found"
	// CodeCursorMismatch: the event the peer last applied (its seq and fingerprint) is not the one this feed holds
	// at that seq: the feed was restored from a backup that kept the database server's identity. The peer resyncs.
	CodeCursorMismatch = "cursor_mismatch"
	// CodeFeedChanged: the feed the peer names (feedId) is not this site's feed any more: it restarted after a
	// restore or failover. A snapshot under way stops here instead of finishing against the old feed.
	CodeFeedChanged = "feed_changed"
	// CodeEpochSuperseded: the peer has seen the repository at a higher epoch than this site holds it: another site
	// was promoted to be its home since, and this one was superseded. The peer stops (diverged) and never applies
	// this site's changes; this site records the higher epoch, and cannot be unfenced.
	CodeEpochSuperseded = "epoch_superseded"
	// CodePromotionPending: the answer to a peer that tells a fenced home it is about to promote its replica
	// (promotion=pending): the home recorded it, and is not unfenced until the peer confirms or cancels it.
	CodePromotionPending = "promotion_pending"
	// CodePromotionCancelled: the answer to promotion=cancel: no promotion of that peer at that epoch is pending.
	CodePromotionCancelled = "promotion_cancelled"
	// CodePromotionRefused: the home did not take the peer's tell (it is not fenced, or the promotion was
	// cancelled at the home, or confirmed already); the message says why.
	CodePromotionRefused = "promotion_refused"
)

// ErrorBody is the body of an error answer of the replication API.
type ErrorBody struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
	// The feed's header, in answers to an authenticated peer.
	*FeedHeader
}

// FeedHeader is in every document the replication API returns.
type FeedHeader struct {
	Protocol int    `json:"protocol,omitempty"`
	FeedID   string `json:"feedId,omitempty"`
	Epoch    int64  `json:"epoch,omitempty"`
	// Head is the last seq the feed has handed out, when the document was read.
	Head int64 `json:"head"`
}

// RepositoryRef names the repository a document is about.
type RepositoryRef struct {
	Name  string `json:"name"`
	UID   string `json:"uid"`
	Epoch int64  `json:"epoch"`
	// Deleted is set when the repository no longer exists at this site: only its remaining feed rows are served.
	Deleted bool `json:"deleted,omitempty"`
	// Fenced is set while the repository is fenced at this site for the promotion of a replica at another site: it
	// accepts no change. FencedSeq is the seq of the feed row the fence wrote, once the sequencer has stamped it: a
	// peer that has applied up to it holds every change this site made to the repository.
	Fenced    bool   `json:"fenced,omitempty"`
	FencedSeq *int64 `json:"fencedSeq,omitempty"`
}

// Event is one feed row.
type Event struct {
	Seq    int64     `json:"seq"`
	Type   string    `json:"type"`
	Path   string    `json:"path,omitempty"`
	Digest string    `json:"digest,omitempty"`
	Size   *int64    `json:"size,omitempty"`
	At     time.Time `json:"at"`
}

// FeedPage is a page of a repository's feed.
type FeedPage struct {
	FeedHeader
	Repository RepositoryRef `json:"repository"`
	// After is the cursor asked for. Next is the cursor to ask for next: the seq of the last row looked at, or the
	// head when no more rows of the repository are visible. Rows the filters dropped advance it too.
	After  int64   `json:"after"`
	Next   int64   `json:"next"`
	More   bool    `json:"more"`
	Events []Event `json:"events"`
	// Remaining counts the repository's events after Next, up to the head (filtered or not), and OldestRemaining is
	// when the first of them was written: what the peer has still to read once it has applied this page.
	Remaining       int64      `json:"remaining"`
	OldestRemaining *time.Time `json:"oldestRemaining,omitempty"`
}

// Record is the current state of an artifact at its home.
type Record struct {
	Path        string            `json:"path"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	ContentType string            `json:"contentType"`
	Metadata    json.RawMessage   `json:"metadata,omitempty"`
	PURL        string            `json:"purl,omitempty"`
	Licenses    []string          `json:"licenses,omitempty"`
	PublishedAt *time.Time        `json:"publishedAt,omitempty"`
	UploadedBy  string            `json:"uploadedBy,omitempty"`
	LegalHold   bool              `json:"legalHold,omitempty"`
	CreatedAt   time.Time         `json:"createdAt"`
	UpdatedAt   time.Time         `json:"updatedAt"`
	Properties  map[string]string `json:"properties,omitempty"`
}

// RecordDoc is the answer to a record request.
type RecordDoc struct {
	FeedHeader
	Repository RepositoryRef `json:"repository"`
	Record     *Record       `json:"record"`
}

// SnapshotPage is a page of every record of a repository, by path.
type SnapshotPage struct {
	FeedHeader
	Repository RepositoryRef `json:"repository"`
	// After is the path asked for; Next is the path to ask for next (the last one looked at).
	After   string    `json:"after"`
	Next    string    `json:"next"`
	More    bool      `json:"more"`
	Records []*Record `json:"records"`
}

// RepositoryDoc is the definition of a replicated repository, as far as it shapes serving. Permissions, policies,
// quotas, cleanup and export targets are each site's own.
type RepositoryDoc struct {
	FeedHeader
	Repository RepositoryRef   `json:"repository"`
	Format     string          `json:"format"`
	Kind       string          `json:"kind"`
	Definition json.RawMessage `json:"definition"`
	// Promoted is set if this site's repository was a replica that was promoted to be the home: what it did not hold
	// of its old home then.
	Promoted *Promoted `json:"promoted,omitempty"`
}

// Promoted describes what a replica promoted to be its repository's home did not hold of the old home's: the paths
// outside the include and exclude patterns it replicated with, and the paths whose changes it had parked (open
// divergence). The old home, demoted, lists its own artifacts there as divergence rather than converging them.
type Promoted struct {
	Include []string  `json:"include,omitempty"`
	Exclude []string  `json:"exclude,omitempty"`
	Parked  []string  `json:"parked,omitempty"`
	At      time.Time `json:"at"`
}

// Register adds the replication API routes to mux.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/replication/v1/info", s.serve("info", s.info))
	mux.HandleFunc("GET /api/replication/v1/repositories", s.serve("repositories", s.listRepositories))
	mux.HandleFunc("GET /api/replication/v1/repositories/{name}", s.serve("repository", s.repository))
	mux.HandleFunc("GET /api/replication/v1/repositories/{name}/feed", s.serve("feed", s.feed))
	mux.HandleFunc("GET /api/replication/v1/repositories/{name}/snapshot", s.serve("snapshot", s.snapshot))
	mux.HandleFunc("GET /api/replication/v1/repositories/{name}/record", s.serve("record", s.record))
	mux.HandleFunc("GET /api/replication/v1/repositories/{name}/blobs/{digest}", s.serve("blob", s.blob))
	mux.HandleFunc("GET /api/replication/v1/repositories/{name}/signing", s.serve("signing", s.signing))
	mux.HandleFunc("/api/replication/", s.serve("other", func(w http.ResponseWriter, _ *http.Request, c *call) {
		s.fail(w, c, http.StatusNotFound, CodeNotFound, "no such replication API endpoint")
	}))
}

// call is an authenticated request of a peer.
type call struct {
	key   *Key
	state feedState
}

type feedState struct {
	FeedID string
	Epoch  int64
	Head   int64
}

func (st feedState) header() FeedHeader {
	return FeedHeader{Protocol: Protocol, FeedID: st.FeedID, Epoch: st.Epoch, Head: st.Head}
}

// statusWriter records the status for the request metric. It overrides WriteHeader only: bodies are written by
// the handlers to the response writer itself, JSON with its content type set (httpx.JSON) and blobs as
// application/octet-stream attachments.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

// serve authenticates a peer's request (only a replication key is accepted) and runs f.
func (s *Service) serve(endpoint string, f func(http.ResponseWriter, *http.Request, *call)) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		w := &statusWriter{ResponseWriter: rw}
		// Nothing this API serves is for a browser to render, or to guess the type of.
		rw.Header().Set("X-Content-Type-Options", "nosniff")
		peer := ""
		defer func() {
			code := w.code
			if code == 0 {
				code = http.StatusOK
			}
			metrics.ReplicationRequests.WithLabelValues(peer, endpoint, strconv.Itoa(code)).Inc()
		}()
		if v := r.Header.Get(HeaderProtocol); v != "" && v != strconv.Itoa(Protocol) {
			httpx.JSON(w, http.StatusBadRequest, ErrorBody{Error: fmt.Sprintf(
				"this site speaks replication protocol %d, not %s; upgrade replicas before their home", Protocol, v)})
			return
		}
		c, err := s.authenticate(r)
		if err != nil {
			if errors.Is(err, errKeyCheck) {
				httpx.Error(w, s.log, err)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="stashyard-replication"`)
			httpx.JSON(w, http.StatusUnauthorized, ErrorBody{Error: err.Error()})
			return
		}
		peer = c.key.Peer
		if err := s.pool.QueryRow(r.Context(), "SELECT feed_id::text, epoch, last_seq FROM replication_feed_state").
			Scan(&c.state.FeedID, &c.state.Epoch, &c.state.Head); err != nil {
			httpx.Error(w, s.log, err)
			return
		}
		h := w.Header()
		h.Set(HeaderProtocol, strconv.Itoa(Protocol))
		h.Set(HeaderFeedID, c.state.FeedID)
		h.Set(HeaderEpoch, strconv.FormatInt(c.state.Epoch, 10))
		f(w, r, c)
	}
}

var (
	errNoKey = errors.New("a replication key (Authorization: Bearer syr_...) is required; API keys, sessions, " +
		"passwords and SCIM tokens are not accepted here")
	errBadKey = errors.New("invalid, expired or revoked replication key")
	// errKeyCheck: checking a key failed for a reason other than the key (a database error).
	errKeyCheck = errors.New("replication: key check failed")
)

// authenticate accepts only a replication key, as a bearer token.
func (s *Service) authenticate(r *http.Request) (*call, error) {
	scheme, secret, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	secret = strings.TrimSpace(secret)
	if !ok || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(secret, iam.ReplicationKeyPrefix) {
		return nil, errNoKey
	}
	ip := s.opts.ClientIP(r)
	k, err := s.resolveKey(r.Context(), secret)
	if errors.Is(err, ErrNotFound) {
		if ok, suppressed := s.refusals.audit(ip); ok {
			details := map[string]any{"hint": keyHint(secret)}
			if suppressed > 0 {
				details["refusedSinceLastEntry"] = suppressed
			}
			s.audit(r.Context(), audit.Entry{Actor: "anonymous", Action: "replication.key.refused", IP: ip,
				Details: details})
		}
		return nil, errBadKey
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errKeyCheck, err)
	}
	if s.recordUse(r.Context(), k, ip) {
		s.audit(r.Context(), audit.Entry{Actor: "peer:" + k.Peer, Action: "replication.key.use", Target: k.Peer, IP: ip,
			Success: true, Details: map[string]any{"key": k.ID, "name": k.Name}})
	}
	return &call{key: k}, nil
}

func (s *Service) audit(ctx context.Context, e audit.Entry) {
	if s.opts.Audit != nil {
		s.opts.Audit.Record(ctx, e)
	}
}

func (s *Service) fail(w http.ResponseWriter, c *call, status int, code, msg string) {
	h := c.state.header()
	httpx.JSON(w, status, ErrorBody{Error: msg, Code: code, FeedHeader: &h})
}

func (s *Service) notFound(w http.ResponseWriter, c *call, what string) {
	s.fail(w, c, http.StatusNotFound, CodeNotFound, what+" not found, or not granted to peer "+c.key.Peer)
}

// Info describes this site's feed to a peer.
type Info struct {
	FeedHeader
	Peer     string   `json:"peer"`
	Versions []int    `json:"versions"`
	Events   []string `json:"events"`
	// NodesWithoutFeed are this site's live nodes whose build does not write the feed (a rolling upgrade from an
	// earlier release): changes they make reach a peer only through its reconcile.
	NodesWithoutFeed []string `json:"nodesWithoutFeed"`
}

func (s *Service) info(w http.ResponseWriter, r *http.Request, c *call) {
	old, err := system.NodesWithout(r.Context(), s.pool, system.FeatureReplication)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	if old == nil {
		old = []string{}
	}
	httpx.JSON(w, http.StatusOK, Info{FeedHeader: c.state.header(), Peer: c.key.Peer, Versions: []int{Protocol},
		Events: Events, NodesWithoutFeed: old})
}

// feedIDParam checks the request's feedId, the feed the peer follows, against this site's: a peer following another
// feed (this one restarted) gets 410 feed_changed and resyncs. It reports whether to go on.
func (s *Service) feedIDParam(w http.ResponseWriter, r *http.Request, c *call) bool {
	if id := r.URL.Query().Get("feedId"); id != "" && id != c.state.FeedID {
		s.fail(w, c, http.StatusGone, CodeFeedChanged, fmt.Sprintf(
			"this site's feed is %s, not %s: it restarted (a restore or failover); resync from a snapshot", c.state.FeedID, id))
		return false
	}
	return true
}

// epochParam checks the request's epoch, the repository epoch the peer has seen, against the repository's here. A
// higher one means another site was promoted to be the repository's home since this one was: the peer must not apply
// anything from here (409 epoch_superseded). With promotion (pending, confirm or cancel), the request is a peer's
// tell about its promotion at that epoch (tell.go), which the home records. It reports whether to go on.
func (s *Service) epochParam(w http.ResponseWriter, r *http.Request, c *call, g *grantedRepo) bool {
	q := r.URL.Query()
	v, op := q.Get("epoch"), q.Get("promotion")
	if op != "" && op != tellPending && op != tellConfirm && op != tellCancel {
		httpx.Error(w, s.log, invalid("promotion must be pending, confirm or cancel"))
		return false
	}
	if v == "" {
		if op != "" {
			httpx.Error(w, s.log, invalid("promotion needs the epoch the promotion sets"))
			return false
		}
		return true
	}
	epoch, err := strconv.ParseInt(v, 10, 64)
	if err != nil || epoch < 1 {
		httpx.Error(w, s.log, invalid("epoch must be the repository epoch the peer has seen (a positive number)"))
		return false
	}
	if op != "" {
		s.receiveTell(w, r, c, g, op, epoch)
		return false
	}
	if g.Deleted || epoch <= g.Epoch {
		return true
	}
	ctx, cancel := bg(r.Context())
	defer cancel()
	tag, err := s.pool.Exec(ctx, `UPDATE repositories SET replication_superseded_epoch = $2
		WHERE id = $1 AND coalesce(replication_superseded_epoch, 0) < $2`, g.ID, epoch)
	if err != nil {
		s.log.Warn("replication: record a superseding epoch", "repository", g.Name, "err", err)
	} else if tag.RowsAffected() > 0 {
		s.log.Error("replication: a peer has seen this repository at a higher epoch: another site was promoted to be "+
			"its home; fence this one and demote it to a replica (docs/replication-runbook.md)", "repository", g.Name,
			"peer", c.key.Peer, "epoch", g.Epoch, "peerEpoch", epoch)
		s.audit(ctx, audit.Entry{Actor: "peer:" + c.key.Peer, Action: "replication.epoch.superseded", Target: g.Name,
			IP: s.opts.ClientIP(r), Details: map[string]any{"epoch": g.Epoch, "peerEpoch": epoch}})
	}
	s.superseded(w, c, g, epoch)
	return false
}

// superseded refuses a peer that has seen the repository at a higher epoch than this site's.
func (s *Service) superseded(w http.ResponseWriter, c *call, g *grantedRepo, epoch int64) {
	s.fail(w, c, http.StatusConflict, CodeEpochSuperseded, fmt.Sprintf(
		"repository %s is at epoch %d here, but this peer has seen epoch %d: another site was promoted to be its "+
			"home; this site's changes must not be applied", g.Name, g.Epoch, epoch))
}

// Fingerprint identifies a feed event a peer applied, beside its seq: a hash of its path, and its digest. A feed
// restored from a backup hands the seq out again for another change, whose fingerprint differs.
func Fingerprint(path, digest string) string {
	h := sha256.Sum256([]byte(path))
	return hex.EncodeToString(h[:16]) + "/" + digest
}

// grantedRepo is a repository a peer may read.
type grantedRepo struct {
	ID int64
	RepositoryRef
}

// grants is true for a repository r that grants the peer named by the expression peer: a local repository at its
// home with replication enabled and the peer in local.replication.peers.
func grants(peer string) string {
	return `r.kind = 'local' AND r.replication_home IS NULL
	AND r.config #>> '{local,replication,enabled}' = 'true'
	AND coalesce(r.config #> '{local,replication,peers}', '[]'::jsonb) ? ` + peer
}

// grantedWhere selects the live repositories that grant the peer named $1; grantsPeer those that grant peer p.
var (
	grantedWhere = grants("$1")
	grantsPeer   = grants("p.name")
)

// uidRE matches a repository uid.
var uidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// uidParam reads the request's uid parameter: "" if absent.
func uidParam(r *http.Request) (string, error) {
	uid := strings.ToLower(r.URL.Query().Get("uid"))
	if uid != "" && !uidRE.MatchString(uid) {
		return "", invalid("uid must be a repository's uid (a UUID)")
	}
	return uid, nil
}

// fenceColumns select whether a repository r is fenced, and the seq of the feed row its fence wrote: the
// repository.update row written in the fence's transaction, so created at the same transaction time (the fence sets
// replication_fenced_at to now()). Found through the feed's created_at index, and only while fenced.
const fenceColumns = `r.replication_fenced_at IS NOT NULL,
	CASE WHEN r.replication_fenced_at IS NOT NULL THEN (SELECT f.seq FROM replication_feed f
		WHERE f.created_at = r.replication_fenced_at AND f.seq IS NOT NULL AND f.repository_uid = r.uid
		  AND f.type = 'repository.update' ORDER BY f.seq LIMIT 1) END`

// live finds the live repository of that name, if it grants the peer.
func (s *Service) live(ctx context.Context, c *call, name string) (*grantedRepo, error) {
	var g grantedRepo
	err := s.pool.QueryRow(ctx, `SELECT r.id, r.name, r.uid::text, r.replication_epoch, `+fenceColumns+`
		FROM repositories r WHERE r.name = $2 AND `+grantedWhere, c.key.Peer, name).
		Scan(&g.ID, &g.Name, &g.UID, &g.Epoch, &g.Fenced, &g.FencedSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// deleted finds a deleted repository of that name (with that uid, if one is given; else the last one deleted)
// whose remaining feed rows name the peer. Only its feed is served.
func (s *Service) deleted(ctx context.Context, c *call, name, uid string) (*grantedRepo, error) {
	var g grantedRepo
	err := s.pool.QueryRow(ctx, `SELECT f.repository, f.repository_uid::text, f.repository_epoch FROM replication_feed f
		WHERE f.repository = $2 AND ($3 = '' OR f.repository_uid = nullif($3, '')::uuid) AND $1 = ANY (f.peers)
		  AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.uid = f.repository_uid)
		ORDER BY f.id DESC LIMIT 1`, c.key.Peer, name, uid).Scan(&g.Name, &g.UID, &g.Epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	g.Deleted = true
	return &g, nil
}

// replaced answers that the repository of that name is not the one with the uid the peer follows: it was deleted
// and another created under its name.
func (s *Service) replaced(w http.ResponseWriter, c *call, g *grantedRepo, uid string) {
	s.fail(w, c, http.StatusConflict, CodeRepositoryReplaced, fmt.Sprintf(
		"repository %s is now %s, not %s: the repository this peer followed was deleted; replicate the new one from a snapshot",
		g.Name, g.UID, uid))
}

// repoFor resolves the request's {name} for a live repository that grants the peer, writing the error if there is
// none. The request's uid, required if needUID, must be the repository's: else it answers 409 repository_replaced.
func (s *Service) repoFor(w http.ResponseWriter, r *http.Request, c *call, needUID bool) *grantedRepo {
	uid, err := uidParam(r)
	if err == nil && needUID && uid == "" {
		err = invalid("uid is required: the uid of the repository the peer replicates")
	}
	if err != nil {
		httpx.Error(w, s.log, err)
		return nil
	}
	g, err := s.live(r.Context(), c, r.PathValue("name"))
	switch {
	case err != nil:
		httpx.Error(w, s.log, err)
		return nil
	case g == nil:
		s.notFound(w, c, "repository "+r.PathValue("name"))
		return nil
	case uid != "" && uid != g.UID:
		s.replaced(w, c, g, uid)
		return nil
	}
	return g
}

// RepositoryList lists the repositories granted to the peer.
type RepositoryList struct {
	FeedHeader
	Repositories []RepositoryRef `json:"repositories"`
}

func (s *Service) listRepositories(w http.ResponseWriter, r *http.Request, c *call) {
	rows, err := s.pool.Query(r.Context(), `SELECT r.name, r.uid::text, r.replication_epoch, false, `+fenceColumns+`
		FROM repositories r WHERE `+grantedWhere+` ORDER BY r.name`, c.key.Peer)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	refs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[RepositoryRef])
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	if refs == nil {
		refs = []RepositoryRef{}
	}
	httpx.JSON(w, http.StatusOK, RepositoryList{FeedHeader: c.state.header(), Repositories: refs})
}

func (s *Service) repository(w http.ResponseWriter, r *http.Request, c *call) {
	g := s.repoFor(w, r, c, false)
	if g == nil {
		return
	}
	rp, err := s.repos.Get(r.Context(), g.Name)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	// What shapes serving, and nothing that is each site's own (exportTargets, quota, replication itself).
	def := map[string]any{"description": rp.Description}
	if l := rp.Local; l != nil {
		def["local"] = map[string]any{"allowOverwrite": l.AllowOverwrite, "overwriteRules": l.OverwriteRules,
			"maxUploadSize": l.MaxUploadSize, "versionPolicy": l.VersionPolicy, "distribution": l.Distribution}
	}
	raw, err := json.Marshal(def)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	doc := RepositoryDoc{FeedHeader: c.state.header(), Repository: g.RepositoryRef, Format: rp.Format,
		Kind: string(rp.Kind), Definition: raw}
	if err := s.pool.QueryRow(r.Context(), `SELECT replication_promoted FROM repositories WHERE id = $1`, g.ID).
		Scan(&doc.Promoted); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		httpx.Error(w, s.log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, doc)
}

// filters reads the include and exclude path patterns of a request: a path is served if it matches an include
// pattern (or there are none) and no exclude pattern. Repository events are always served.
func filters(r *http.Request) (include, exclude []string, err error) {
	q := r.URL.Query()
	include, exclude = q["include"], q["exclude"]
	for _, p := range append(append([]string{}, include...), exclude...) {
		if err := pathmatch.Validate(p); err != nil || p == "" {
			return nil, nil, invalid("include and exclude must be path patterns: %q", p)
		}
	}
	return include, exclude, nil
}

func wanted(include, exclude []string, path string) bool {
	if path == "" {
		return true
	}
	return (len(include) == 0 || pathmatch.Any(include, path)) && !pathmatch.Any(exclude, path)
}

func limitParam(r *http.Request, def, most int) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, invalid("limit must be a positive number")
	}
	return min(n, most), nil
}

// readOnly runs fn in one read-only, repeatable-read transaction, so everything it reads is one snapshot: the
// head and the rows below it agree.
func (s *Service) readOnly(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, fn)
}

// feed serves a page of a repository's feed after a cursor, and records the cursor as how far the peer has read.
func (s *Service) feed(w http.ResponseWriter, r *http.Request, c *call) {
	q := r.URL.Query()
	after, err := strconv.ParseInt(q.Get("after"), 10, 64)
	if q.Get("after") == "" {
		after, err = 0, nil
	}
	if err != nil || after < 0 {
		httpx.Error(w, s.log, invalid("after must be a seq (a number, 0 for the start)"))
		return
	}
	limit, err := limitParam(r, maxFeedPage, maxFeedPage)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	include, exclude, err := filters(r)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	// last and fingerprint name the last event the peer applied in this repository: the feed must hold that event
	// at that seq, or have deleted it.
	var last int64
	fp := q.Get("fingerprint")
	if v := q.Get("last"); v != "" {
		if last, err = strconv.ParseInt(v, 10, 64); err != nil || last < 1 || last > after || fp == "" {
			httpx.Error(w, s.log, invalid("last must be the seq of the last event applied, at most after, with its fingerprint"))
			return
		}
	}
	if !s.feedIDParam(w, r, c) {
		return
	}
	g, ok := s.feedRepo(w, r, c)
	if !ok || !s.epochParam(w, r, c, g) {
		return
	}
	page := FeedPage{Repository: g.RepositoryRef, After: after, Events: []Event{}}
	var (
		acked, floor int64
		hasCursor    bool
		mismatch     string
	)
	err = s.readOnly(r.Context(), func(tx pgx.Tx) error {
		var st feedState
		if err := tx.QueryRow(r.Context(), "SELECT feed_id::text, epoch, last_seq FROM replication_feed_state").
			Scan(&st.FeedID, &st.Epoch, &st.Head); err != nil {
			return err
		}
		c.state = st
		page.FeedHeader = st.header()
		err := tx.QueryRow(r.Context(), `SELECT acked_seq, floor_seq FROM replication_peer_cursors
			WHERE peer_id = $1 AND repository_uid = $2`, c.key.peerID, g.UID).Scan(&acked, &floor)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		hasCursor = err == nil
		if after > st.Head || !hasCursor || after < floor {
			return nil
		}
		if last > 0 {
			// The row at that seq, unless retention deleted it, must be the event the peer applied.
			var uid, path, digest string
			err := tx.QueryRow(r.Context(), `SELECT repository_uid::text, path, coalesce(digest, '')
				FROM replication_feed WHERE seq = $1`, last).Scan(&uid, &path, &digest)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
			case err != nil:
				return err
			case uid != g.UID || Fingerprint(path, digest) != fp:
				mismatch = fmt.Sprintf("this feed holds another event at seq %d than the one this peer applied: "+
					"the feed was restored from a backup; resync from a snapshot", last)
				return nil
			}
		}
		// A deleted repository's rows go only to the peers they name: those it granted when each was written.
		rows, err := tx.Query(r.Context(), `SELECT seq, type, path, coalesce(digest, ''), size, created_at
			FROM replication_feed WHERE repository_uid = $1 AND seq > $2 AND seq <= $3
			  AND (NOT $5 OR $6 = ANY (peers))
			ORDER BY seq LIMIT $4`,
			g.UID, after, st.Head, limit+1, g.Deleted, c.key.Peer)
		if err != nil {
			return err
		}
		events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Event])
		if err != nil {
			return err
		}
		page.Next = st.Head
		if len(events) > limit {
			events, page.More = events[:limit], true
			page.Next = events[limit-1].Seq
		}
		for _, e := range events {
			if wanted(include, exclude, e.Path) {
				page.Events = append(page.Events, e)
			}
		}
		if page.More {
			return tx.QueryRow(r.Context(), `SELECT count(*), min(created_at) FROM replication_feed
				WHERE repository_uid = $1 AND seq > $2 AND seq <= $3 AND (NOT $4 OR $5 = ANY (peers))`,
				g.UID, page.Next, st.Head, g.Deleted, c.key.Peer).Scan(&page.Remaining, &page.OldestRemaining)
		}
		return nil
	})
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	h := page.FeedHeader
	w.Header().Set(HeaderFeedID, h.FeedID)
	w.Header().Set(HeaderEpoch, strconv.FormatInt(h.Epoch, 10))
	switch {
	case after > h.Head:
		s.fail(w, c, http.StatusConflict, CodeCursorAhead, fmt.Sprintf(
			"cursor %d is past this feed's head %d: it belongs to another feed, or this one was restored from a backup", after, h.Head))
		return
	case !hasCursor:
		s.fail(w, c, http.StatusGone, CodeSnapshotRequired, fmt.Sprintf(
			"peer %s has no cursor in this repository's feed (it never started one, or lost the repository since): "+
				"start with a snapshot", c.key.Peer))
		return
	case after < floor:
		s.fail(w, c, http.StatusGone, CodeCursorExpired, fmt.Sprintf(
			"changes after %d were deleted (up to %d) before this cursor read them; resync from a snapshot", after, floor))
		return
	case mismatch != "":
		s.fail(w, c, http.StatusGone, CodeCursorMismatch, mismatch)
		return
	}
	if after > acked {
		s.ack(r.Context(), c.key.peerID, g.UID, after)
	}
	httpx.JSON(w, http.StatusOK, page)
}

// feedRepo resolves the repository whose feed a request reads: the live repository of that name (if the request's
// uid is absent or its own), or else a deleted repository of that name that the peer followed (the one with the
// request's uid, or the last one deleted). A uid that names neither, while a live repository has the name, answers
// 409 repository_replaced.
func (s *Service) feedRepo(w http.ResponseWriter, r *http.Request, c *call) (*grantedRepo, bool) {
	uid, err := uidParam(r)
	if err != nil {
		httpx.Error(w, s.log, err)
		return nil, false
	}
	name := r.PathValue("name")
	g, err := s.live(r.Context(), c, name)
	if err == nil && (g == nil || (uid != "" && uid != g.UID)) {
		var d *grantedRepo
		if d, err = s.deleted(r.Context(), c, name, uid); err == nil {
			switch {
			case d != nil:
				g = d
			case g != nil:
				s.replaced(w, c, g, uid)
				return nil, false
			}
		}
	}
	if err != nil {
		httpx.Error(w, s.log, err)
		return nil, false
	}
	if g == nil {
		s.notFound(w, c, "repository "+name)
		return nil, false
	}
	return g, true
}

// ack records how far a peer has read a repository's feed: every row up to after is applied there. It only moves a
// cursor up, and never creates one: a cursor removed meanwhile (the grant ended) stays removed.
func (s *Service) ack(ctx context.Context, peerID int64, uid string, after int64) {
	ctx, cancel := bg(ctx)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `UPDATE replication_peer_cursors SET acked_seq = $3, updated_at = now()
		WHERE peer_id = $1 AND repository_uid = $2 AND acked_seq < $3`, peerID, uid, after); err != nil {
		s.log.Warn("replication: record a peer's cursor", "err", err)
	}
}

// startCursor gives the peer a cursor in the repository's feed, at the head, if it has none: a snapshot starts
// here, and the snapshot's head (read after this) is at or above it. It is created only while the repository grants
// the peer: the repository row is share-locked, so a change that ends the grant either commits first (and no cursor
// is made) or waits for this one (and removes it).
func (s *Service) startCursor(ctx context.Context, c *call, g *grantedRepo) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO replication_peer_cursors (peer_id, repository_uid, acked_seq, floor_seq)
		SELECT $2, r.uid, st.last_seq, st.last_seq FROM repositories r, replication_feed_state st
		WHERE r.id = $3 AND `+grantedWhere+`
		FOR SHARE OF r
		ON CONFLICT (peer_id, repository_uid) DO NOTHING`, c.key.Peer, c.key.peerID, g.ID)
	return err
}

// recordColumns select a Record from artifacts a, with its properties.
const recordColumns = `a.path, a.blob_digest, a.size, a.content_type, a.metadata, coalesce(a.purl, ''), a.licenses,
	a.published_at, coalesce(a.uploaded_by, ''), a.legal_hold, a.created_at, a.updated_at,
	(SELECT jsonb_object_agg(p.key, p.value) FROM artifact_properties p WHERE p.artifact_id = a.id)`

func scanRecord(row pgx.Row) (*Record, error) {
	var rec Record
	var props map[string]string
	err := row.Scan(&rec.Path, &rec.Digest, &rec.Size, &rec.ContentType, &rec.Metadata, &rec.PURL, &rec.Licenses,
		&rec.PublishedAt, &rec.UploadedBy, &rec.LegalHold, &rec.CreatedAt, &rec.UpdatedAt, &props)
	if err != nil {
		return nil, err
	}
	if len(rec.Licenses) == 0 {
		rec.Licenses = nil
	}
	rec.Properties = props
	return &rec, nil
}

// record serves the current record of one path.
func (s *Service) record(w http.ResponseWriter, r *http.Request, c *call) {
	g := s.repoFor(w, r, c, true)
	if g == nil {
		return
	}
	path := r.URL.Query().Get("path")
	if path == "" {
		httpx.Error(w, s.log, invalid("path is required"))
		return
	}
	var rec *Record
	err := s.readOnly(r.Context(), func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), "SELECT last_seq FROM replication_feed_state").Scan(&c.state.Head); err != nil {
			return err
		}
		var err error
		rec, err = scanRecord(tx.QueryRow(r.Context(), "SELECT "+recordColumns+
			" FROM artifacts a WHERE a.repository_id = $1 AND a.path = $2", g.ID, path))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		s.notFound(w, c, "artifact "+path)
		return
	}
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, RecordDoc{FeedHeader: c.state.header(), Repository: g.RepositoryRef, Record: rec})
}

// snapshot serves a page of every record of a repository, by path, for a peer's backfill and resync. The peer takes
// the head of its first page as the cursor to follow the feed from once it has every page: a change committed
// after it has a seq above it, and one committed before is in the pages.
func (s *Service) snapshot(w http.ResponseWriter, r *http.Request, c *call) {
	g := s.repoFor(w, r, c, false)
	if g == nil {
		return
	}
	limit, err := limitParam(r, maxSnapshotPage, maxSnapshotPage)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	include, exclude, err := filters(r)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	if !s.feedIDParam(w, r, c) || !s.epochParam(w, r, c, g) {
		return
	}
	after := r.URL.Query().Get("after")
	if after == "" {
		s.audit(r.Context(), audit.Entry{Actor: "peer:" + c.key.Peer, Action: "replication.snapshot", Target: g.Name,
			IP: s.opts.ClientIP(r), Success: true, Details: map[string]any{"key": c.key.ID}})
	}
	// The cursor first: it holds the feed's rows from here on for the peer, who follows the feed from this
	// snapshot's head once it has every page.
	if err := s.startCursor(r.Context(), c, g); err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	page := SnapshotPage{Repository: g.RepositoryRef, After: after, Next: after, Records: []*Record{}}
	err = s.readOnly(r.Context(), func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), "SELECT last_seq FROM replication_feed_state").Scan(&c.state.Head); err != nil {
			return err
		}
		rows, err := tx.Query(r.Context(), "SELECT "+recordColumns+
			" FROM artifacts a WHERE a.repository_id = $1 AND a.path > $2 ORDER BY a.path LIMIT $3", g.ID, after, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		var recs []*Record
		for rows.Next() {
			rec, err := scanRecord(rows)
			if err != nil {
				return err
			}
			recs = append(recs, rec)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(recs) > limit {
			recs, page.More = recs[:limit], true
		}
		for _, rec := range recs {
			page.Next = rec.Path
			if wanted(include, exclude, rec.Path) {
				page.Records = append(page.Records, rec)
			}
		}
		return nil
	})
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	page.FeedHeader = c.state.header()
	httpx.JSON(w, http.StatusOK, page)
}

// blob serves a blob of a repository by digest, with single byte ranges, so a peer resumes an interrupted
// transfer. Only blobs an artifact of the repository holds are served.
func (s *Service) blob(w http.ResponseWriter, r *http.Request, c *call) {
	g := s.repoFor(w, r, c, true)
	if g == nil {
		return
	}
	digest := r.PathValue("digest")
	if !digestRE.MatchString(digest) {
		httpx.Error(w, s.log, invalid("a blob is named by its digest, sha256:<64 hex digits>"))
		return
	}
	var size int64
	err := s.pool.QueryRow(r.Context(), `SELECT size FROM artifacts WHERE repository_id = $1 AND blob_digest = $2 LIMIT 1`,
		g.ID, digest).Scan(&size)
	if errors.Is(err, pgx.ErrNoRows) {
		s.notFound(w, c, "blob "+digest)
		return
	}
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	h := w.Header()
	// Blob bytes are served as an opaque download, never with the artifact's own content type.
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", "attachment")
	h.Set("ETag", `"`+digest+`"`)
	h.Set("Accept-Ranges", "bytes")
	offset, length, status := int64(0), size, http.StatusOK
	if rg := r.Header.Get("Range"); rg != "" {
		start, end, ok := parseRange(rg, size)
		if !ok {
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", size))
			s.fail(w, c, http.StatusRequestedRangeNotSatisfiable, "", "invalid range")
			return
		}
		offset, length, status = start, end-start+1, http.StatusPartialContent
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
	}
	h.Set("Content-Length", strconv.FormatInt(length, 10))
	if r.Method == http.MethodHead || length == 0 {
		w.WriteHeader(status)
		return
	}
	rc, err := s.blobs.Open(r.Context(), digest, size, offset, length)
	if err != nil {
		h.Del("Content-Length")
		h.Del("Content-Range")
		httpx.Error(w, s.log, err)
		return
	}
	defer func() { _ = rc.Close() }()
	w.WriteHeader(status)
	n, err := io.Copy(w, rc)
	metrics.ReplicationBytes.Add(float64(n))
	if err != nil {
		s.log.Warn("replication: blob transfer interrupted", "peer", c.key.Peer, "digest", digest, "err", err)
	}
}

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// parseRange parses a single "bytes=a-b", "bytes=a-" or "bytes=-n" range of a blob of size bytes.
func parseRange(h string, size int64) (start, end int64, ok bool) {
	spec, found := strings.CutPrefix(h, "bytes=")
	if !found || strings.Contains(spec, ",") || size == 0 {
		return 0, 0, false
	}
	a, b, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false
	}
	if a == "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false
		}
		return max(size-n, 0), size - 1, true
	}
	st, err := strconv.ParseInt(a, 10, 64)
	if err != nil || st < 0 || st >= size {
		return 0, 0, false
	}
	e := size - 1
	if b != "" {
		v, err := strconv.ParseInt(b, 10, 64)
		if err != nil || v < st {
			return 0, 0, false
		}
		e = min(v, size-1)
	}
	return st, e, true
}
