// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/notify"
)

// Request statuses.
const (
	RequestPending  = "pending"
	RequestApproved = "approved"
	RequestRejected = "rejected"
)

// ErrDecided is returned when approving or rejecting a request that is no longer pending.
var ErrDecided = fmt.Errorf("%w: the request was already decided", httpx.ErrConflict)

// ExceptionRequest asks for an exception (requirements §5, §8). Anyone who can read the repository may submit one;
// a user with the scan-exception permission approves it, which creates the exception, or rejects it.
type ExceptionRequest struct {
	ID         int64    `json:"id"`
	Repository string   `json:"repository"`
	Package    string   `json:"package,omitempty"`
	Ecosystem  string   `json:"ecosystem,omitempty"`
	Name       string   `json:"name,omitempty"`
	Versions   string   `json:"versions,omitempty"`
	Digest     string   `json:"digest,omitempty"`
	Advisories []string `json:"advisories"`
	Rules      []string `json:"rules"`
	Reason     string   `json:"reason"`
	// ExpiresAt is the expiry asked for; the approver may shorten it.
	ExpiresAt   time.Time  `json:"expiresAt"`
	RequestedBy string     `json:"requestedBy"`
	Status      string     `json:"status"`
	DecidedBy   string     `json:"decidedBy,omitempty"`
	DecidedAt   *time.Time `json:"decidedAt,omitempty"`
	// Note is the approver's or rejecter's comment.
	Note string `json:"note,omitempty"`
	// ExceptionID is the exception an approval created (cleared if it is later revoked).
	ExceptionID *int64    `json:"exceptionId,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

// exception returns the exception the request asks for.
func (q *ExceptionRequest) exception() *Exception {
	return &Exception{Repository: q.Repository, Package: q.Package, Versions: q.Versions, Digest: q.Digest,
		Advisories: q.Advisories, Rules: q.Rules, Reason: q.Reason, ExpiresAt: q.ExpiresAt}
}

const requestColumns = `id, repository, ecosystem, name, versions, digest, advisories, rules, reason, expires_at,
	requested_by, status, decided_by, decided_at, note, exception_id, created_at`

func scanRequest(row pgx.Row) (*ExceptionRequest, error) {
	var q ExceptionRequest
	if err := row.Scan(&q.ID, &q.Repository, &q.Ecosystem, &q.Name, &q.Versions, &q.Digest, &q.Advisories, &q.Rules,
		&q.Reason, &q.ExpiresAt, &q.RequestedBy, &q.Status, &q.DecidedBy, &q.DecidedAt, &q.Note, &q.ExceptionID,
		&q.CreatedAt); err != nil {
		return nil, err
	}
	if q.Name != "" {
		q.Package = packageRef(q.Ecosystem, q.Name)
	}
	return &q, nil
}

// CreateRequest stores a pending request by requester, after the same validation as an exception. Requests name
// one repository.
func (s *Store) CreateRequest(ctx context.Context, q *ExceptionRequest, requester string, maxLifetime time.Duration) (*ExceptionRequest, error) {
	if q.Repository == "*" {
		return nil, invalid("a request names one repository")
	}
	e := q.exception()
	if err := e.validate(time.Now(), maxLifetime); err != nil {
		return nil, err
	}
	return scanRequest(s.pool.QueryRow(ctx, `INSERT INTO vuln_exception_requests (repository, ecosystem, name,
		versions, digest, advisories, rules, reason, expires_at, requested_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING `+requestColumns,
		e.Repository, e.Ecosystem, e.Name, e.Versions, e.Digest, e.Advisories, e.Rules, e.Reason, e.ExpiresAt, requester))
}

// GetRequest returns one request.
func (s *Store) GetRequest(ctx context.Context, id int64) (*ExceptionRequest, error) {
	q, err := scanRequest(s.pool.QueryRow(ctx, "SELECT "+requestColumns+" FROM vuln_exception_requests WHERE id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("exception request %d %w", id, ErrNotFound)
	}
	return q, err
}

// ListRequests returns requests, newest first, in one status or (status "") all, at most limit.
func (s *Store) ListRequests(ctx context.Context, status string, limit int) ([]*ExceptionRequest, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+requestColumns+` FROM vuln_exception_requests
		WHERE $1 = '' OR status = $1 ORDER BY id DESC LIMIT $2`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ExceptionRequest{}
	for rows.Next() {
		q, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// RequestDecision is the body of an approval or a rejection.
type RequestDecision struct {
	// ExpiresAt, when set on an approval, replaces the requested expiry (to shorten it, or to renew one that passed
	// while the request waited).
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	Note      string     `json:"note,omitempty"`
}

// ApproveRequest turns a pending request into an exception approved by approver, in one transaction.
func (s *Store) ApproveRequest(ctx context.Context, id int64, approver string, d RequestDecision, maxLifetime time.Duration) (*ExceptionRequest, *Exception, error) {
	var q *ExceptionRequest
	var e *Exception
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		q, err = lockPending(ctx, tx, id)
		if err != nil {
			return err
		}
		want := q.exception()
		if d.ExpiresAt != nil {
			want.ExpiresAt = *d.ExpiresAt
		}
		if err := want.validate(time.Now(), maxLifetime); err != nil {
			return err
		}
		e, err = insertException(ctx, tx, want, approver)
		if err != nil {
			return err
		}
		q, err = scanRequest(tx.QueryRow(ctx, `UPDATE vuln_exception_requests SET status = 'approved', decided_by = $2,
			decided_at = now(), note = $3, exception_id = $4 WHERE id = $1 RETURNING `+requestColumns,
			id, approver, strings.TrimSpace(d.Note), e.ID))
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return q, e, nil
}

// RejectRequest rejects a pending request.
func (s *Store) RejectRequest(ctx context.Context, id int64, by string, d RequestDecision) (*ExceptionRequest, error) {
	var q *ExceptionRequest
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := lockPending(ctx, tx, id); err != nil {
			return err
		}
		var err error
		q, err = scanRequest(tx.QueryRow(ctx, `UPDATE vuln_exception_requests SET status = 'rejected', decided_by = $2,
			decided_at = now(), note = $3 WHERE id = $1 RETURNING `+requestColumns, id, by, strings.TrimSpace(d.Note)))
		return err
	})
	return q, err
}

// lockPending locks a request row and checks that it is pending, so two deciders cannot both act on it.
func lockPending(ctx context.Context, tx pgx.Tx, id int64) (*ExceptionRequest, error) {
	q, err := scanRequest(tx.QueryRow(ctx, "SELECT "+requestColumns+" FROM vuln_exception_requests WHERE id = $1 FOR UPDATE", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("exception request %d %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	if q.Status != RequestPending {
		return nil, ErrDecided
	}
	return q, nil
}

// insertException inserts a validated exception and announces the change.
func insertException(ctx context.Context, tx pgx.Tx, e *Exception, approver string) (*Exception, error) {
	out, err := scanException(tx.QueryRow(ctx, `INSERT INTO vuln_exceptions (repository, ecosystem, name, versions,
		digest, advisories, rules, reason, approver, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING `+exceptionColumns, e.Repository, e.Ecosystem, e.Name, e.Versions, e.Digest, e.Advisories, e.Rules,
		e.Reason, approver, e.ExpiresAt))
	if err != nil {
		return nil, err
	}
	return out, notify.Publish(ctx, tx, Topic, "exceptions")
}
