// SPDX-License-Identifier: Apache-2.0

// Package webhook sends signed HTTP notifications of repository events to configured URLs (docs/how-to/webhooks.md;
// the outbox design is ADR 0016).
//
// It is an outbox, like the export outbox (ADR 0016). The code that commits a change (an upload, a deletion, a
// release, disabling a user) calls Emit in its transaction, and Emit inserts one webhook_deliveries row per webhook
// that wants the event, so a committed change is never left unannounced, whatever happens to the node afterwards.
// Workers on every node claim due rows with FOR UPDATE SKIP LOCKED under a lease that a heartbeat extends; the
// deliveries of one webhook and resource are made in order. A failed delivery is retried with exponential backoff
// and jitter; after its last attempt its row is marked failed. Rows stay after they finish, as the delivery log,
// until they are pruned, and any finished delivery can be redelivered.
package webhook

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/secret"
)

// Event types.
const (
	ArtifactUploaded    = "artifact.uploaded"
	ArtifactOverwritten = "artifact.overwritten"
	ArtifactDeleted     = "artifact.deleted"
	DownloadBlocked     = "download.blocked"
	ReleaseCreated      = "release.created"
	UserDisabled        = "user.disabled"
	// AllEvents subscribes a webhook to every event, including types added later.
	AllEvents = "*"
)

// Events lists the event types.
var Events = []string{ArtifactUploaded, ArtifactOverwritten, ArtifactDeleted, DownloadBlocked, ReleaseCreated, UserDisabled}

// globalOnly are the events that belong to no repository, which only global webhooks receive.
var globalOnly = []string{UserDisabled}

// Webhook is a configured receiver. Its secret is not part of it: the API never returns secrets.
type Webhook struct {
	ID int64 `json:"id"`
	// RepositoryID is the repository the webhook belongs to; 0 for a global webhook.
	RepositoryID int64 `json:"-"`
	// Repository names it; empty for a global webhook.
	Repository  string    `json:"repository,omitempty"`
	URL         string    `json:"url"`
	Events      []string  `json:"events"`
	Enabled     bool      `json:"enabled"`
	Description string    `json:"description"`
	CreatedBy   string    `json:"createdBy"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	// LastDelivery is the newest entry of the delivery log, if there is one, for lists.
	LastDelivery *LastDelivery `json:"lastDelivery,omitempty"`
}

// LastDelivery summarizes a webhook's newest delivery: its state, the receiver's last status, and when it last
// changed.
type LastDelivery struct {
	ID             int64     `json:"id"`
	State          string    `json:"state"`
	ResponseStatus *int      `json:"responseStatus,omitempty"`
	At             time.Time `json:"at"`
}

// Input creates or replaces a webhook.
type Input struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
	// Enabled defaults to true.
	Enabled     *bool  `json:"enabled"`
	Description string `json:"description"`
	// Secret is the signing key. Omitted when creating, one is generated and returned once; omitted when
	// replacing, the current one is kept, unless the URL changes, which needs a new secret.
	Secret string `json:"secret"`
}

// Secret length limits.
const (
	MinSecret = 16
	MaxSecret = 256
)

var (
	// ErrNotFound is returned for a webhook or delivery that does not exist (or not in the given scope).
	ErrNotFound = fmt.Errorf("%w: webhook", httpx.ErrNotFound)
	// ErrNoSecretsKey is returned when webhooks cannot store a secret.
	ErrNoSecretsKey = fmt.Errorf("%w: webhooks need a secrets key to store their signing secret (set STASHYARD_SECRETS_KEY)",
		httpx.ErrBadRequest)
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{httpx.ErrBadRequest}, args...)...)
}

// validate checks in for a webhook of a repository (global false) or a global one, and returns its events,
// sorted and without duplicates.
func (s *Service) validate(ctx context.Context, in *Input, global bool) ([]string, error) {
	if err := s.guardFor(global).ValidateURL(ctx, in.URL); err != nil {
		return nil, invalid("%s", err.Error())
	}
	if len(in.Description) > 500 {
		return nil, invalid("description is longer than 500 characters")
	}
	if in.Secret != "" && (len(in.Secret) < MinSecret || len(in.Secret) > MaxSecret) {
		return nil, invalid("secret must be %d-%d characters", MinSecret, MaxSecret)
	}
	if len(in.Events) == 0 {
		return nil, invalid("events must name at least one event, or \"*\"")
	}
	var events []string
	for _, e := range in.Events {
		switch {
		case e == AllEvents || slices.Contains(Events, e):
		default:
			return nil, invalid("unknown event %q (known: %s, or *)", e, strings.Join(Events, ", "))
		}
		if !global && slices.Contains(globalOnly, e) {
			return nil, invalid("event %q belongs to no repository: only global webhooks receive it", e)
		}
		if !slices.Contains(events, e) {
			events = append(events, e)
		}
	}
	slices.Sort(events)
	return events, nil
}

func (s *Service) seal(secretText string) (string, error) {
	sealed, err := s.box.Seal(secretText)
	if errors.Is(err, secret.ErrNoKey) {
		return "", ErrNoSecretsKey
	}
	return sealed, err
}

const webhookColumns = `w.id, coalesce(w.repository_id, 0), coalesce(r.name, ''), w.url, w.events, w.enabled,
	w.description, w.created_by, w.created_at, w.updated_at, ld.id, ld.state, ld.response_status, ld.updated_at`

// webhookFrom joins each webhook's newest delivery (webhook_deliveries_log serves it).
const webhookFrom = ` FROM webhooks w LEFT JOIN repositories r ON r.id = w.repository_id
	LEFT JOIN LATERAL (SELECT d.id, d.state, d.response_status, d.updated_at FROM webhook_deliveries d
		WHERE d.webhook_id = w.id ORDER BY d.id DESC LIMIT 1) ld ON true`

func scanWebhook(row pgx.Row) (*Webhook, error) {
	var w Webhook
	var ldID *int64
	var ldState *string
	var ldStatus *int
	var ldAt *time.Time
	err := row.Scan(&w.ID, &w.RepositoryID, &w.Repository, &w.URL, &w.Events, &w.Enabled, &w.Description,
		&w.CreatedBy, &w.CreatedAt, &w.UpdatedAt, &ldID, &ldState, &ldStatus, &ldAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err == nil && ldID != nil && ldState != nil && ldAt != nil {
		w.LastDelivery = &LastDelivery{ID: *ldID, State: *ldState, ResponseStatus: ldStatus, At: *ldAt}
	}
	return &w, err
}

// Scope selects webhooks: those of one repository, the global ones, or all of them.
type Scope struct {
	// RepositoryID selects the webhooks of a repository; 0 selects the global webhooks, unless All is set.
	RepositoryID int64
	All          bool
}

func (sc Scope) where(arg int) string {
	if sc.All {
		return fmt.Sprintf("($%d::bigint IS NOT NULL OR true)", arg)
	}
	return fmt.Sprintf("coalesce(w.repository_id, 0) = $%d::bigint", arg)
}

// List returns the webhooks in scope, oldest first.
func (s *Service) List(ctx context.Context, sc Scope) ([]*Webhook, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+webhookColumns+webhookFrom+" WHERE "+sc.where(1)+" ORDER BY w.id",
		sc.RepositoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Webhook{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Get returns a webhook in scope.
func (s *Service) Get(ctx context.Context, sc Scope, id int64) (*Webhook, error) {
	return scanWebhook(s.pool.QueryRow(ctx, "SELECT "+webhookColumns+webhookFrom+" WHERE w.id = $2 AND "+sc.where(1),
		sc.RepositoryID, id))
}

// Create adds a webhook to a repository (repoID), or a global one (repoID 0). Without a secret in in, one is
// generated and returned as generated: the only time it is shown.
func (s *Service) Create(ctx context.Context, repoID int64, in Input, by string) (hook *Webhook, generated string, err error) {
	events, err := s.validate(ctx, &in, repoID == 0)
	if err != nil {
		return nil, "", err
	}
	if in.Secret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, "", err
		}
		in.Secret = hex.EncodeToString(b)
		generated = in.Secret
	}
	sealed, err := s.seal(in.Secret)
	if err != nil {
		return nil, "", err
	}
	enabled := in.Enabled == nil || *in.Enabled
	var id int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO webhooks (repository_id, url, secret, events, enabled, description, created_by)
		VALUES (nullif($1::bigint, 0), $2, $3, $4, $5, $6, $7) RETURNING id`,
		repoID, in.URL, sealed, events, enabled, in.Description, by).Scan(&id); err != nil {
		return nil, "", err
	}
	hook, err = s.Get(ctx, Scope{All: true}, id)
	if err != nil {
		return nil, "", err
	}
	return hook, generated, nil
}

// ErrSecretRequired is returned when a webhook's URL changes without a new secret: deliveries signed with the old
// secret, pending ones included, must not go to a URL someone else chose.
var ErrSecretRequired = fmt.Errorf("%w: changing the url needs a new secret", httpx.ErrBadRequest)

// Update replaces a webhook in scope. An empty secret keeps the current one, unless the URL changes
// (ErrSecretRequired).
func (s *Service) Update(ctx context.Context, sc Scope, id int64, in Input) (*Webhook, error) {
	cur, err := s.Get(ctx, sc, id)
	if err != nil {
		return nil, err
	}
	if in.URL != cur.URL && in.Secret == "" {
		return nil, ErrSecretRequired
	}
	events, err := s.validate(ctx, &in, cur.RepositoryID == 0)
	if err != nil {
		return nil, err
	}
	sealed := ""
	if in.Secret != "" {
		if sealed, err = s.seal(in.Secret); err != nil {
			return nil, err
		}
	}
	enabled := in.Enabled == nil || *in.Enabled
	tag, err := s.pool.Exec(ctx, `UPDATE webhooks SET url = $2, events = $3, enabled = $4, description = $5,
		secret = coalesce(nullif($6, ''), secret), updated_at = now() WHERE id = $1 AND ($6 <> '' OR url = $2)`,
		id, in.URL, events, enabled, in.Description, sealed)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		// Deleted meanwhile, or its URL changed meanwhile and this update would keep the secret for a new URL.
		if _, err := s.Get(ctx, sc, id); err != nil {
			return nil, err
		}
		return nil, ErrSecretRequired
	}
	if enabled {
		s.Kick()
	}
	return s.Get(ctx, sc, id)
}

// Delete removes a webhook in scope with its delivery log and pending deliveries.
func (s *Service) Delete(ctx context.Context, sc Scope, id int64) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM webhooks w WHERE w.id = $2 AND "+sc.where(1), sc.RepositoryID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Delivery is one entry of a webhook's delivery log.
type Delivery struct {
	ID int64 `json:"id"`
	// DeliveryID is sent as X-Stashyard-Delivery, the same on every attempt.
	DeliveryID string `json:"deliveryId"`
	Event      string `json:"event"`
	Resource   string `json:"resource"`
	// State is pending (waiting, or waiting for a retry), running, succeeded or failed (out of attempts).
	State    string `json:"state"`
	Attempts int    `json:"attempts"`
	// NextAttemptAt is when a pending delivery is next tried.
	NextAttemptAt *time.Time `json:"nextAttemptAt,omitempty"`
	// ResponseStatus is the HTTP status of the last answer, if there was one, and DurationMS how long it took.
	ResponseStatus *int `json:"responseStatus,omitempty"`
	DurationMS     *int `json:"durationMs,omitempty"`
	// LastError is why the last attempt failed, with URLs cut to their host.
	LastError    string          `json:"lastError,omitempty"`
	RedeliveryOf *int64          `json:"redeliveryOf,omitempty"`
	DeliveredAt  *time.Time      `json:"deliveredAt,omitempty"`
	CreatedAt    time.Time       `json:"createdAt"`
	UpdatedAt    time.Time       `json:"updatedAt"`
	Payload      json.RawMessage `json:"payload"`
}

// Deliveries returns the delivery log of a webhook, newest first: up to limit entries with an id below before
// (0 for the newest).
func (s *Service) Deliveries(ctx context.Context, webhookID int64, limit int, before int64) ([]*Delivery, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, delivery_id::text, event, resource, state, attempts,
		CASE WHEN state = 'pending' THEN run_at END, response_status, duration_ms, coalesce(last_error, ''),
		redelivery_of, delivered_at, created_at, updated_at, payload
		FROM webhook_deliveries WHERE webhook_id = $1 AND ($3 = 0 OR id < $3) ORDER BY id DESC LIMIT $2`,
		webhookID, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Delivery{}
	for rows.Next() {
		var d Delivery
		var payload []byte
		if err := rows.Scan(&d.ID, &d.DeliveryID, &d.Event, &d.Resource, &d.State, &d.Attempts, &d.NextAttemptAt,
			&d.ResponseStatus, &d.DurationMS, &d.LastError, &d.RedeliveryOf, &d.DeliveredAt, &d.CreatedAt,
			&d.UpdatedAt, &payload); err != nil {
			return nil, err
		}
		d.Payload = payload
		out = append(out, &d)
	}
	return out, rows.Err()
}

// Redeliver queues a finished delivery (succeeded or failed) of a webhook again, as a new delivery with a new
// delivery id and the same payload (and event id). It returns the new delivery's id.
func (s *Service) Redeliver(ctx context.Context, webhookID, id int64) (int64, error) {
	var newID int64
	err := s.pool.QueryRow(ctx, `INSERT INTO webhook_deliveries (webhook_id, event, resource, payload, redelivery_of)
		SELECT webhook_id, event, resource, payload, id FROM webhook_deliveries
		WHERE id = $2 AND webhook_id = $1 AND state IN ('succeeded', 'failed') RETURNING id`, webhookID, id).Scan(&newID)
	if errors.Is(err, pgx.ErrNoRows) {
		var state string
		err := s.pool.QueryRow(ctx, "SELECT state FROM webhook_deliveries WHERE id = $2 AND webhook_id = $1",
			webhookID, id).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, fmt.Errorf("%w: delivery %d", httpx.ErrNotFound, id)
		}
		if err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("%w: delivery %d is %s; only finished deliveries can be redelivered", httpx.ErrConflict, id, state)
	}
	if err != nil {
		return 0, err
	}
	s.Kick()
	return newID, nil
}

// Prune deletes finished deliveries last changed before retention ago, in batches, and returns how many.
func (s *Service) Prune(ctx context.Context, retention time.Duration) (int64, error) {
	const batch = 10000
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, `DELETE FROM webhook_deliveries WHERE id IN (
			SELECT id FROM webhook_deliveries WHERE state IN ('succeeded', 'failed')
			  AND updated_at < now() - make_interval(secs => $1) LIMIT $2)`, retention.Seconds(), batch)
		total += tag.RowsAffected()
		if err != nil || tag.RowsAffected() < batch {
			return total, err
		}
	}
}

// Event is a change to announce.
type Event struct {
	Type string
	// RepositoryID is the repository the event belongs to; 0 if none, or if it is given by name.
	RepositoryID int64
	// Repository names the repository when RepositoryID is not known.
	Repository string
	// LocalOnly drops the event unless the repository is a local one (uploads into a remote repository's cache
	// are not uploads).
	LocalOnly bool
	// Resource orders deliveries: the deliveries of one webhook and resource are made in order.
	Resource string
	// ResourcePath, when Resource is empty, makes the resource the artifact at this path of the event's
	// repository ("artifact:<repository id>:<path>"), for events that know the repository only by name.
	ResourcePath string
	// Coalesce, if positive, drops the event for a webhook that already has a delivery of the same type, resource
	// and CoalesceKey (the data's digest) that is pending or running, or was queued less than Coalesce ago.
	Coalesce    time.Duration
	CoalesceKey string
	// Data is the event's own part of the payload.
	Data any
}

// Emit queues a delivery of e to every enabled webhook that wants it, in tx: a global webhook, or one of e's
// repository. The payload is
//
//	{"id": <event id>, "event": <type>, "occurredAt": <time>, "repository": <name, if any>, "data": <e.Data>}
//
// The event id is the same in the payload of every webhook's delivery of the event.
func (s *Service) Emit(ctx context.Context, tx pgx.Tx, e Event) error {
	data, err := json.Marshal(e.Data)
	if err != nil {
		return err
	}
	byRepo := e.RepositoryID != 0 || e.Repository != ""
	_, err = tx.Exec(ctx, `WITH r AS (
			SELECT id, name FROM repositories
			WHERE ((id = $1::bigint AND $1 <> 0) OR ($1 = 0 AND name = $2::text)) AND (NOT $6::boolean OR kind = 'local')
		), ev AS (SELECT gen_random_uuid() AS id),
		k AS (SELECT coalesce(nullif($4::text, ''), 'artifact:' || (SELECT id FROM r) || ':' || $8::text) AS resource)
		INSERT INTO webhook_deliveries (webhook_id, event, resource, payload)
		SELECT w.id, $3::text, k.resource, jsonb_strip_nulls(jsonb_build_object('id', ev.id, 'event', $3::text,
			'occurredAt', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'repository', r.name)) ||
			jsonb_build_object('data', $5::jsonb)
		FROM webhooks w CROSS JOIN ev CROSS JOIN k LEFT JOIN r ON true
		WHERE w.enabled AND ($3 = ANY(w.events) OR '*' = ANY(w.events))
		  AND (NOT $7::boolean OR r.id IS NOT NULL)
		  AND (w.repository_id IS NULL OR w.repository_id = r.id)
		  AND k.resource IS NOT NULL
		  AND NOT ($9::float8 > 0 AND EXISTS (SELECT 1 FROM webhook_deliveries x
			WHERE x.webhook_id = w.id AND x.resource = k.resource AND x.event = $3::text
			  AND coalesce(x.payload->'data'->>'digest', '') = $10::text
			  AND (x.state IN ('pending', 'running') OR x.created_at > now() - make_interval(secs => $9::float8))))`,
		e.RepositoryID, e.Repository, e.Type, e.Resource, data, e.LocalOnly, byRepo, e.ResourcePath,
		e.Coalesce.Seconds(), e.CoalesceKey)
	if err != nil {
		return fmt.Errorf("queue webhook deliveries: %w", err)
	}
	return nil
}

// ArtifactData is the data of artifact events.
type ArtifactData struct {
	Path        string `json:"path"`
	Digest      string `json:"digest,omitempty"`
	Size        *int64 `json:"size,omitempty"`
	ContentType string `json:"contentType,omitempty"`
	UploadedBy  string `json:"uploadedBy,omitempty"`
}

// InTx implements artifact.Hook: uploads, overwrites and deletions in local repositories (restoring a file from
// the trash counts as an upload).
func (s *Service) InTx(ctx context.Context, tx pgx.Tx, c artifact.Change) error {
	typ := ArtifactUploaded
	data := ArtifactData{Path: c.Path}
	switch {
	case c.Deleted:
		typ = ArtifactDeleted
	default:
		if c.Overwritten {
			typ = ArtifactOverwritten
		}
		size := c.Size
		data.Digest, data.Size, data.ContentType, data.UploadedBy = c.Digest, &size, c.ContentType, c.UploadedBy
	}
	return s.Emit(ctx, tx, Event{Type: typ, RepositoryID: c.RepositoryID, LocalOnly: true,
		Resource: fmt.Sprintf("artifact:%d:%s", c.RepositoryID, c.Path), Data: data})
}

// Committed implements artifact.Hook: it wakes an idle worker on this node.
func (s *Service) Committed() { s.Kick() }

var _ artifact.Hook = (*Service)(nil)

// BlockedData is the data of download.blocked.
type BlockedData struct {
	Path       string   `json:"path"`
	Digest     string   `json:"digest,omitempty"`
	PURL       string   `json:"purl,omitempty"`
	Severity   string   `json:"severity"`
	Advisories []string `json:"advisories"`
	Rules      []string `json:"rules"`
	Actor      string   `json:"actor,omitempty"`
}

// BlockedCoalesce is the window in which repeated blocked downloads of one artifact are announced once per
// webhook: anyone may repeat a download of a public repository, and every repetition is in the vulnerability
// event log anyway.
const BlockedCoalesce = 5 * time.Minute

// DownloadBlockedTx queues download.blocked, at most once per webhook, artifact and content while one is pending
// or within BlockedCoalesce. It runs in the transaction that records the event in the vulnerability event log
// (there is no other transaction: a blocked download changes nothing). Its resource is the artifact's, so it is
// ordered with the artifact's uploads and deletions.
func (s *Service) DownloadBlockedTx(ctx context.Context, tx pgx.Tx, repository string, d BlockedData) error {
	return s.Emit(ctx, tx, Event{Type: DownloadBlocked, Repository: repository, ResourcePath: d.Path, Data: d,
		Coalesce: BlockedCoalesce, CoalesceKey: d.Digest})
}

// ReleaseData is the data of release.created.
type ReleaseData struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	CreatedBy     string `json:"createdBy,omitempty"`
	ArtifactCount int    `json:"artifactCount"`
	// Artifacts lists the first MaxReleaseArtifacts artifacts; ArtifactsTruncated is set when there are more
	// (the release API lists them all).
	Artifacts          any  `json:"artifacts"`
	ArtifactsTruncated bool `json:"artifactsTruncated,omitempty"`
}

// MaxReleaseArtifacts bounds the artifacts listed in a release.created payload.
const MaxReleaseArtifacts = 100

// ReleaseCreatedTx queues release.created in the transaction that creates the release.
func (s *Service) ReleaseCreatedTx(ctx context.Context, tx pgx.Tx, repoID int64, d ReleaseData) error {
	return s.Emit(ctx, tx, Event{Type: ReleaseCreated, RepositoryID: repoID,
		Resource: fmt.Sprintf("release:%d:%s", repoID, d.Name), Data: d})
}

// UserData is the data of user.disabled.
type UserData struct {
	Username string `json:"username"`
}

// UserDisabledTx queues user.disabled in the transaction that disables the user.
func (s *Service) UserDisabledTx(ctx context.Context, tx pgx.Tx, username string) error {
	return s.Emit(ctx, tx, Event{Type: UserDisabled, Resource: "user:" + username, Data: UserData{Username: username}})
}
