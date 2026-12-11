// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

func (a *api) registerAudit(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/audit", a.listAudit)
}

// auditEntry builds an entry for an actor that is not the request's principal (failed logins, CI exchanges).
func auditEntry(a *api, r *http.Request, actor, action, target string, success bool, details map[string]any) audit.Entry {
	return audit.Entry{Actor: actor, Action: action, Target: target, IP: a.Auth.ClientIP(r), Success: success, Details: details}
}

type auditList struct {
	Entries []audit.Entry `json:"entries"`
	// Next, when set, is the `before` value for the next (older) page.
	Next int64 `json:"next,omitempty"`
}

// listAudit returns audit entries as JSON, or exports them with format=csv or format=jsonl.
func (a *api) listAudit(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	q := r.URL.Query()
	f := audit.Filter{Actor: q.Get("actor"), Action: q.Get("action"), Target: q.Get("target"), Limit: 100}
	for key, dst := range map[string]*time.Time{"since": &f.Since, "until": &f.Until} {
		if s := q.Get(key); s != "" {
			t, err := time.Parse(time.RFC3339, s)
			if err != nil {
				a.fail(w, fmt.Errorf("%w: %s must be an RFC 3339 time", httpx.ErrBadRequest, key))
				return
			}
			*dst = t
		}
	}
	if s := q.Get("before"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			a.fail(w, fmt.Errorf("%w: before must be an entry id", httpx.ErrBadRequest))
			return
		}
		f.Before = n
	}
	format := q.Get("format")
	if format == "csv" || format == "jsonl" {
		f.Limit = 10000
	}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 10000 {
			a.fail(w, fmt.Errorf("%w: limit must be 1-10000", httpx.ErrBadRequest))
			return
		}
		f.Limit = n
	}
	entries, err := a.Audit.List(r.Context(), f)
	if err != nil {
		a.fail(w, err)
		return
	}
	export := func(ctype, ext string, write func(io.Writer, []audit.Entry) error) {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="stashyard-audit.`+ext+`"`)
		if err := write(w, entries); err != nil {
			a.Log.Warn("audit export", "err", err)
		}
	}
	switch format {
	case "csv":
		export("text/csv; charset=utf-8", "csv", audit.WriteCSV)
	case "jsonl":
		export("application/x-ndjson", "jsonl", audit.WriteJSONLines)
	case "", "json":
		out := auditList{Entries: entries}
		if len(entries) == f.Limit {
			out.Next = entries[len(entries)-1].ID
		}
		httpx.JSON(w, http.StatusOK, out)
	default:
		a.fail(w, fmt.Errorf("%w: format must be json, csv or jsonl", httpx.ErrBadRequest))
	}
}

func (a *api) apply(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	p, _ := a.Auth.Principal(r)
	doc, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		a.fail(w, fmt.Errorf("%w: %w", httpx.ErrBadRequest, err))
		return
	}
	res, err := a.Apply(r.Context(), doc, p.Name())
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "system.apply", "", map[string]any{"result": res})
	httpx.JSON(w, http.StatusOK, res)
}
