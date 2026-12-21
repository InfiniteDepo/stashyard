// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

func (a *api) registerRequests(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/vulnerabilities/exception-requests", a.listRequests)
	mux.HandleFunc("POST /api/v1/vulnerabilities/exception-requests", a.createRequest)
	mux.HandleFunc("GET /api/v1/vulnerabilities/exception-requests/{id}", a.getRequest)
	mux.HandleFunc("POST /api/v1/vulnerabilities/exception-requests/{id}/approve", a.approveRequest)
	mux.HandleFunc("POST /api/v1/vulnerabilities/exception-requests/{id}/reject", a.rejectRequest)
}

// requestView is a request with whether the caller may approve or reject it.
type requestView struct {
	*vuln.ExceptionRequest
	CanDecide bool `json:"canDecide"`
}

type requestList struct {
	Requests []requestView `json:"requests"`
}

// view checks that p may see q (read on its repository, or it is their own request) and whether p may decide it.
func (a *api) view(r *http.Request, p *auth.Principal, q *vuln.ExceptionRequest) (requestView, bool) {
	v := requestView{ExceptionRequest: q}
	rp, err := a.Repos.Get(r.Context(), q.Repository)
	if err != nil {
		// The repository is gone: admins and the requester still see the request; nobody can approve it.
		return v, p.IsAdmin() || q.RequestedBy == p.Name()
	}
	if ok, err := a.Auth.Allowed(r.Context(), p, rp, "", auth.Read); err != nil || (!ok && q.RequestedBy != p.Name()) {
		return v, false
	}
	if q.Status == vuln.RequestPending && q.RequestedBy != p.Name() {
		// Deciding needs scan-exception on the whole repository (mayGrantExceptions).
		ok, err := a.Auth.AllowedEverywhere(r.Context(), p, rp, auth.ScanException)
		v.CanDecide = err == nil && ok && (!vuln.WaivesMalicious(q.Rules) || p.IsAdmin())
	}
	return v, true
}

// listRequests returns the requests the caller can see, newest first; ?status= filters.
func (a *api) listRequests(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", vuln.RequestPending, vuln.RequestApproved, vuln.RequestRejected:
	default:
		a.fail(w, fmt.Errorf("%w: status must be pending, approved or rejected", httpx.ErrBadRequest))
		return
	}
	limit, err := queryInt(r, "limit", 100, 1000)
	if err != nil {
		a.fail(w, err)
		return
	}
	all, err := a.Vuln.Store().ListRequests(r.Context(), status, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := requestList{Requests: []requestView{}}
	for _, q := range all {
		if v, ok := a.view(r, p, q); ok {
			out.Requests = append(out.Requests, v)
		}
	}
	httpx.JSON(w, http.StatusOK, out)
}

// createRequest submits a request; it needs read on the repository.
func (a *api) createRequest(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	var in vuln.ExceptionRequest
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if in.Repository == "" || in.Repository == "*" {
		a.fail(w, fmt.Errorf("%w: repository must name one repository", vuln.ErrInvalid))
		return
	}
	rp, err := a.Repos.Get(r.Context(), in.Repository)
	if err != nil {
		a.fail(w, err)
		return
	}
	if err := a.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		a.fail(w, err)
		return
	}
	q, err := a.Vuln.Store().CreateRequest(r.Context(), &in, p.Name(), a.Vuln.ExceptionMaxLifetime())
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "vulnerabilities.exception-request.create", q.Repository, map[string]any{"request": q.ID,
		"package": q.Package, "versions": q.Versions, "digest": q.Digest, "advisories": q.Advisories,
		"rules": q.Rules, "reason": q.Reason, "expiresAt": q.ExpiresAt})
	v, _ := a.view(r, p, q)
	httpx.JSON(w, http.StatusCreated, v)
}

// requestFromPath loads the request named in the path, as the caller sees it (403 if they may not, like an
// exception on a repository they may not read; request ids are sequential, so a 404 would hide nothing).
func (a *api) requestFromPath(w http.ResponseWriter, r *http.Request) (*auth.Principal, requestView, bool) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return nil, requestView{}, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		a.fail(w, fmt.Errorf("exception request %w", vuln.ErrNotFound))
		return nil, requestView{}, false
	}
	q, err := a.Vuln.Store().GetRequest(r.Context(), id)
	if err != nil {
		a.fail(w, err)
		return nil, requestView{}, false
	}
	v, ok := a.view(r, p, q)
	if !ok {
		a.fail(w, fmt.Errorf("%w: exception request %d is on a repository you may not read", auth.ErrForbidden, id))
		return nil, requestView{}, false
	}
	return p, v, true
}

func (a *api) getRequest(w http.ResponseWriter, r *http.Request) {
	if _, v, ok := a.requestFromPath(w, r); ok {
		httpx.JSON(w, http.StatusOK, v)
	}
}

// mayDecide checks that p may approve or reject q: scan-exception on its repository (an admin for a request to
// accept a known malicious package), and not their own request.
func (a *api) mayDecide(w http.ResponseWriter, r *http.Request, p *auth.Principal, q *vuln.ExceptionRequest) bool {
	if q.RequestedBy == p.Name() {
		a.fail(w, fmt.Errorf("%w: someone else must decide your own request", auth.ErrForbidden))
		return false
	}
	if err := a.mayGrantExceptions(r, q.Repository, q.Rules); err != nil {
		a.fail(w, err)
		return false
	}
	return true
}

func (a *api) approveRequest(w http.ResponseWriter, r *http.Request) {
	p, v, ok := a.requestFromPath(w, r)
	if !ok || !a.mayDecide(w, r, p, v.ExceptionRequest) {
		return
	}
	var d vuln.RequestDecision
	if err := decodeOptional(r, &d); err != nil {
		a.fail(w, err)
		return
	}
	q, e, err := a.Vuln.Store().ApproveRequest(r.Context(), v.ID, p.Name(), d, a.Vuln.ExceptionMaxLifetime())
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "vulnerabilities.exception-request.approve", q.Repository, map[string]any{"request": q.ID,
		"exception": e.ID, "requestedBy": q.RequestedBy, "expiresAt": e.ExpiresAt, "note": q.Note,
		"advisories": e.Advisories, "rules": e.Rules, "reason": e.Reason, "malicious": vuln.WaivesMalicious(e.Rules)})
	httpx.JSON(w, http.StatusOK, requestView{ExceptionRequest: q})
}

func (a *api) rejectRequest(w http.ResponseWriter, r *http.Request) {
	p, v, ok := a.requestFromPath(w, r)
	if !ok || !a.mayDecide(w, r, p, v.ExceptionRequest) {
		return
	}
	var d vuln.RequestDecision
	if err := decodeOptional(r, &d); err != nil {
		a.fail(w, err)
		return
	}
	q, err := a.Vuln.Store().RejectRequest(r.Context(), v.ID, p.Name(), d)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "vulnerabilities.exception-request.reject", q.Repository, map[string]any{"request": q.ID,
		"requestedBy": q.RequestedBy, "note": q.Note})
	httpx.JSON(w, http.StatusOK, requestView{ExceptionRequest: q})
}
