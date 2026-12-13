// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/export"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/secret"
)

// Headers of a delivery.
const (
	HeaderEvent     = "X-Stashyard-Event"
	HeaderDelivery  = "X-Stashyard-Delivery"
	HeaderTimestamp = "X-Stashyard-Timestamp"
	HeaderSignature = "X-Stashyard-Signature-256"
)

// Sign returns the X-Stashyard-Signature-256 value of a delivery: "sha256=" and the hex HMAC-SHA256, keyed with
// the webhook's secret, of
//
//	<timestamp> "." <delivery id> "." <body>
//
// where timestamp is the X-Stashyard-Timestamp value (Unix seconds) and delivery id the X-Stashyard-Delivery
// value. Receivers recompute it, compare in constant time, and refuse timestamps more than a few minutes old.
func Sign(secretText string, timestamp int64, deliveryID string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secretText))
	m.Write([]byte(strconv.FormatInt(timestamp, 10) + "." + deliveryID + "."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Options configures a Service.
type Options struct {
	// NodeID identifies this node in locked_by.
	NodeID string
	// Workers is the number of deliveries made at once on this node; 0 makes none here (other nodes deliver).
	Workers int
	// Poll is how often idle workers look for work.
	Poll time.Duration
	// Lease is how long a claim lasts without a heartbeat.
	Lease time.Duration
	// Timeout bounds one delivery attempt: connecting, sending and reading the answer.
	Timeout time.Duration
	// MaxAttempts is how often a delivery is tried before it is marked failed.
	MaxAttempts int
	// BackoffBase and BackoffMax bound the delay before a retry (export.Backoff: exponential, with jitter).
	BackoffBase, BackoffMax time.Duration
	// AllowedNetworks may be reached by global webhooks although they are blocked by default (loopback, private,
	// link-local), and RepositoryAllowedNetworks by repository webhooks, which repository managers configure.
	AllowedNetworks, RepositoryAllowedNetworks []netip.Prefix
	// AllowInsecureHTTP lets http:// URLs reach any allowed address, not only the allowed networks.
	AllowInsecureHTTP bool
	// ShutdownGrace is how long running deliveries may continue after Run's context ends.
	ShutdownGrace time.Duration
	Logger        *slog.Logger
}

// Service stores webhooks, queues their deliveries and makes them.
type Service struct {
	pool *pgxpool.Pool
	box  *secret.Box
	opts Options
	// global and repo are the guards of global and repository webhooks, and globalClient and repoClient their
	// HTTP clients.
	global, repo             Guard
	globalClient, repoClient *http.Client
	wake                     chan struct{}
}

func (s *Service) guardFor(global bool) Guard {
	if global {
		return s.global
	}
	return s.repo
}

// New returns a Service. Call Emit (or use it as the artifact store's hook) in the transactions of changes, and
// Run to deliver.
func New(pool *pgxpool.Pool, box *secret.Box, opts Options) *Service {
	if opts.Workers < 0 {
		opts.Workers = 0
	}
	if opts.Poll <= 0 {
		opts.Poll = time.Second
	}
	if opts.Lease <= 0 {
		opts.Lease = time.Minute
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = 10
	}
	if opts.BackoffBase <= 0 {
		opts.BackoffBase = 10 * time.Second
	}
	if opts.BackoffMax <= 0 {
		opts.BackoffMax = time.Hour
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = 20 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	g := Guard{Allowed: opts.AllowedNetworks, AllowInsecureHTTP: opts.AllowInsecureHTTP,
		Setting: "webhooks.allowedNetworks"}
	r := Guard{Allowed: opts.RepositoryAllowedNetworks, AllowInsecureHTTP: opts.AllowInsecureHTTP,
		Setting: "webhooks.repositoryAllowedNetworks"}
	return &Service{pool: pool, box: box, opts: opts, global: g, repo: r, globalClient: g.Client(opts.Timeout),
		repoClient: r.Client(opts.Timeout), wake: make(chan struct{}, 1)}
}

// Kick wakes an idle worker on this node.
func (s *Service) Kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// claimed is a claimed delivery.
type claimed struct {
	ID         int64
	WebhookID  int64
	DeliveryID string
	Event      string
	Payload    []byte
	Attempts   int
	// ClaimedAt is when this node asked for the claim, no later than the lease it set started.
	ClaimedAt time.Time
}

// Run delivers until ctx ends, then lets running deliveries finish for up to ShutdownGrace before cancelling them
// and releasing their rows.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range s.opts.Workers {
		wg.Go(func() { s.worker(ctx) })
	}
	wg.Wait()
}

func (s *Service) worker(ctx context.Context) {
	for ctx.Err() == nil {
		c, ok, err := s.claim(ctx)
		if err != nil && ctx.Err() == nil {
			s.opts.Logger.Warn("claim webhook delivery", "err", err)
		}
		if !ok {
			select {
			case <-ctx.Done():
			case <-s.wake:
			case <-time.After(s.opts.Poll):
			}
			continue
		}
		s.run(ctx, c)
	}
}

// claim takes the oldest due delivery of an enabled webhook whose resource has no older delivery still to make
// for the same webhook, so that the deliveries of one resource are made in order.
func (s *Service) claim(ctx context.Context) (claimed, bool, error) {
	c := claimed{ClaimedAt: time.Now()}
	err := s.pool.QueryRow(ctx, `
		UPDATE webhook_deliveries SET state = 'running', attempts = attempts + 1, locked_by = $1,
			locked_until = now() + make_interval(secs => $2), updated_at = now()
		WHERE id = (
			SELECT d.id FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id AND w.enabled
			WHERE ((d.state = 'pending' AND d.run_at <= now()) OR (d.state = 'running' AND d.locked_until < now()))
			  AND NOT EXISTS (SELECT 1 FROM webhook_deliveries p
				WHERE p.webhook_id = d.webhook_id AND p.resource = d.resource AND p.id < d.id
				  AND p.state IN ('pending', 'running'))
			ORDER BY d.run_at, d.id
			LIMIT 1
			FOR UPDATE OF d SKIP LOCKED)
		RETURNING id, webhook_id, delivery_id::text, event, payload, attempts`,
		s.opts.NodeID, s.opts.Lease.Seconds()).Scan(&c.ID, &c.WebhookID, &c.DeliveryID, &c.Event, &c.Payload, &c.Attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return claimed{}, false, nil
	}
	if err != nil {
		return claimed{}, false, err
	}
	return c, true, nil
}

var (
	// errNotAllowedPublic is what the delivery log records for a refused address.
	errNotAllowedPublic = fmt.Errorf("%w (the url's host is, or resolves to, an address outside the allowed networks, "+
		"or is http:// outside them; see the webhooks settings)", ErrAddressNotAllowed)
	errLeaseLost = errors.New("webhook delivery lease lost")
	errShutdown  = errors.New("node shutting down")
)

// result is what one attempt got back.
type result struct {
	status   int
	duration time.Duration
}

func (s *Service) run(ctx context.Context, c claimed) {
	log := s.opts.Logger.With("webhook", c.WebhookID, "delivery", c.DeliveryID, "event", c.Event, "attempt", c.Attempts)
	if c.Attempts > s.opts.MaxAttempts {
		// Re-claimed after a crash with no attempts left.
		s.fail(c, result{}, errors.New("lease expired after the last attempt"), log)
		metrics.WebhookDeliveries.WithLabelValues("failed").Inc()
		return
	}
	dctx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	defer cancel(nil)
	stopGrace := context.AfterFunc(ctx, func() {
		t := time.NewTimer(s.opts.ShutdownGrace)
		select {
		case <-t.C:
			cancel(errShutdown)
		case <-dctx.Done():
			t.Stop()
		}
	})
	defer stopGrace()
	hbDone := make(chan struct{})
	go s.heartbeat(dctx, c, cancel, hbDone)

	res, err := s.deliver(dctx, c)
	cancel(nil)
	<-hbDone

	var outcome string
	switch {
	case errors.Is(context.Cause(dctx), errLeaseLost):
		// Another node may make this delivery again: at least once, never a lost one.
		outcome = "lease_lost"
		log.Warn("webhook delivery lease lost; another node may deliver it")
	case err == nil:
		outcome = "succeeded"
		s.succeed(c, res, log)
		log.Info("webhook delivered", "status", res.status, "duration", res.duration.String())
	case errors.Is(context.Cause(dctx), errShutdown):
		outcome = "released"
		log.Info("webhook delivery interrupted by shutdown; releasing")
		s.release(c, log)
	case jobs.IsPermanent(err) || c.Attempts >= s.opts.MaxAttempts:
		outcome = "failed"
		log.Error("webhook delivery failed", "err", Redact(err))
		s.fail(c, res, err, log)
	default:
		outcome = "retry"
		log.Warn("webhook delivery failed; will retry", "err", Redact(err))
		s.retry(c, res, err, log)
	}
	metrics.WebhookDeliveries.WithLabelValues(outcome).Inc()
}

// maxResponse is how much of an answer is read (and dropped), so the connection can be reused.
const maxResponse = 64 << 10

// deliver makes one attempt: it posts the signed payload to the webhook's URL.
func (s *Service) deliver(ctx context.Context, c claimed) (result, error) {
	var url, sealed string
	var global bool
	err := s.pool.QueryRow(ctx, "SELECT url, secret, repository_id IS NULL FROM webhooks WHERE id = $1", c.WebhookID).
		Scan(&url, &sealed, &global)
	if err != nil {
		return result{}, err // a deleted webhook takes its deliveries with it, so this is a database error
	}
	key, err := s.box.Open(sealed)
	if err != nil {
		return result{}, jobs.Permanent(fmt.Errorf("open the webhook secret: %w", err))
	}
	ts := time.Now().Unix()
	req, err := http.NewRequestWithContext(withScheme(ctx, url), http.MethodPost, url, bytes.NewReader(c.Payload))
	if err != nil {
		return result{}, jobs.Permanent(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent())
	req.Header.Set(HeaderEvent, c.Event)
	req.Header.Set(HeaderDelivery, c.DeliveryID)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, Sign(key, ts, c.DeliveryID, c.Payload))
	start := time.Now()
	client := s.repoClient
	if global {
		client = s.globalClient
	}
	resp, err := client.Do(req)
	res := result{duration: time.Since(start)}
	if err != nil {
		if errors.Is(err, ErrAddressNotAllowed) {
			// The delivery log is shown to repository managers: it says only that the address is not allowed, not
			// which address the name resolved to. The details go to the server log.
			s.opts.Logger.Warn("webhook delivery refused: address not allowed", "webhook", c.WebhookID,
				"delivery", c.DeliveryID, "err", Redact(err))
			return res, jobs.Permanent(errNotAllowedPublic)
		}
		return res, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	_ = resp.Body.Close()
	res.status, res.duration = resp.StatusCode, time.Since(start)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := fmt.Sprintf("the receiver answered %s", resp.Status)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			msg += " (redirects are not followed: configure the final URL)"
		}
		return res, errors.New(msg)
	}
	return res, nil
}

// heartbeat extends the lease every third of it until ctx ends. The lease runs from the claim, and from the
// start of each successful renewal; when it has run out without one (the database is unreachable), another node
// may take the delivery over, so the attempt is cancelled. The expiry has a timer of its own, so a renewal stuck
// on a dead connection cannot delay it, and each renewal is bounded by a third of the lease. (The same design as
// the export outbox, ADR 0016.)
func (s *Service) heartbeat(ctx context.Context, c claimed, cancel context.CancelCauseFunc, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(s.opts.Lease / 3)
	defer t.Stop()
	expiry := time.NewTimer(time.Until(c.ClaimedAt.Add(s.opts.Lease)))
	defer expiry.Stop()
	type renewal struct {
		start time.Time
		rows  int64
		err   error
	}
	results := make(chan renewal, 1)
	renewing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry.C:
			s.opts.Logger.Warn("webhook delivery lease not renewed in time; stopping", "delivery", c.DeliveryID)
			cancel(errLeaseLost)
			return
		case <-t.C:
			if renewing {
				continue
			}
			renewing = true
			go func() {
				start := time.Now()
				rctx, rcancel := context.WithTimeout(ctx, s.opts.Lease/3)
				defer rcancel()
				tag, err := s.pool.Exec(rctx, `UPDATE webhook_deliveries SET locked_until = now() + make_interval(secs => $3)
					WHERE id = $1 AND locked_by = $2 AND attempts = $4 AND state = 'running'`,
					c.ID, s.opts.NodeID, s.opts.Lease.Seconds(), c.Attempts)
				results <- renewal{start: start, rows: tag.RowsAffected(), err: err}
			}()
		case r := <-results:
			renewing = false
			switch {
			case r.err != nil:
				s.opts.Logger.Debug("renew webhook delivery lease", "delivery", c.DeliveryID, "err", r.err)
			case r.rows == 0:
				cancel(errLeaseLost)
				return
			default:
				expiry.Reset(time.Until(r.start.Add(s.opts.Lease)))
			}
		}
	}
}

// bg is a short-lived context for bookkeeping that must happen even while shutting down.
func bg() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

// mine is the condition every result update carries: the row is still this node's claim, in this attempt. A node
// that lost its lease (and so its claim) to another must not overwrite what that node records.
const mine = `id = $1 AND locked_by = $2 AND attempts = $3 AND state = 'running'`

func (r result) values() (*int, *int) {
	if r.duration == 0 && r.status == 0 {
		return nil, nil
	}
	ms := int(r.duration.Milliseconds())
	if r.status == 0 {
		return nil, &ms
	}
	st := r.status
	return &st, &ms
}

func (s *Service) succeed(c claimed, res result, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	status, ms := res.values()
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'succeeded', locked_by = NULL,
		locked_until = NULL, response_status = $4, duration_ms = $5, last_error = NULL, delivered_at = now(),
		updated_at = now() WHERE `+mine, c.ID, s.opts.NodeID, c.Attempts, status, ms); err != nil {
		log.Error("record webhook delivery", "err", err)
	}
}

func (s *Service) fail(c claimed, res result, derr error, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	status, ms := res.values()
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'failed', locked_by = NULL,
		locked_until = NULL, response_status = $4, duration_ms = $5, last_error = $6, updated_at = now()
		WHERE `+mine, c.ID, s.opts.NodeID, c.Attempts, status, ms, truncate(Redact(derr))); err != nil {
		log.Error("record webhook delivery failure", "err", err)
	}
}

func (s *Service) retry(c claimed, res result, derr error, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	status, ms := res.values()
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'pending', locked_by = NULL,
		locked_until = NULL, run_at = now() + make_interval(secs => $4), response_status = $5, duration_ms = $6,
		last_error = $7, updated_at = now() WHERE `+mine, c.ID, s.opts.NodeID, c.Attempts,
		export.Backoff(c.Attempts, s.opts.BackoffBase, s.opts.BackoffMax).Seconds(), status, ms,
		truncate(Redact(derr))); err != nil {
		log.Error("schedule webhook delivery retry", "err", err)
	}
}

func (s *Service) release(c claimed, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'pending', attempts = greatest(attempts - 1, 0),
		locked_by = NULL, locked_until = NULL WHERE `+mine, c.ID, s.opts.NodeID, c.Attempts); err != nil {
		log.Error("release webhook delivery", "err", err)
	}
}

// truncate bounds a stored error message.
func truncate(s string) string {
	const maxLen = 2000
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
