// SPDX-License-Identifier: Apache-2.0

// Package audit records who did what, when and from where: logins, permission and configuration changes, key
// lifecycle, uploads and deletes (requirements §7). Entries are only ever appended.
package audit

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaxNameBytes is the most bytes of a caller-supplied name, such as the username of a failed sign-in, that Trim
// keeps.
const MaxNameBytes = 256

// Trim shortens s to at most MaxNameBytes bytes of valid UTF-8, ending in "…" when it cut anything. Use it for
// names the caller chose and the server has not checked (hardening).
func Trim(s string) string {
	if len(s) <= MaxNameBytes && utf8.ValidString(s) {
		return s
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= MaxNameBytes {
		return s
	}
	const ellipsis = "…"
	cut := MaxNameBytes - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}

// Entry is one audit record.
type Entry struct {
	ID      int64          `json:"id"`
	At      time.Time      `json:"at"`
	Actor   string         `json:"actor"`
	Action  string         `json:"action"`
	Target  string         `json:"target"`
	IP      string         `json:"ip"`
	Success bool           `json:"success"`
	Details map[string]any `json:"details"`
}

// Log writes and queries the audit log.
type Log struct {
	pool *pgxpool.Pool
	log  *slog.Logger
}

// New returns a Log.
func New(pool *pgxpool.Pool, log *slog.Logger) *Log {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Log{pool: pool, log: log}
}

// apiKey is the context key of WithAPI.
type apiKey struct{}

// WithAPI marks ctx as serving a request of a compatibility API, such as "artifactory": every entry recorded with
// it, or with a context derived from it, carries "api": name in its details, so the log tells which client surface
// made the change.
func WithAPI(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, apiKey{}, name)
}

// marked returns e with the API of ctx, if any, in a copy of its details.
func marked(ctx context.Context, e Entry) Entry {
	d := maps.Clone(e.Details)
	if d == nil {
		d = map[string]any{}
	}
	if api, ok := ctx.Value(apiKey{}).(string); ok {
		d["api"] = api
	}
	e.Details = d
	return e
}

// Record appends an entry. A failure to write is logged, never returned: the action itself already happened.
// The entry is also written to the structured log, so it reaches log pipelines even if the database is down.
func (l *Log) Record(ctx context.Context, e Entry) {
	e = marked(ctx, e)
	l.log.Info("audit", "actor", Trim(e.Actor), "action", e.Action, "target", Trim(e.Target), "ip", e.IP, "success", e.Success)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := l.pool.Exec(ctx, `INSERT INTO audit_log (actor, action, target, ip, success, details)
		VALUES ($1, $2, $3, $4, $5, $6)`, e.Actor, e.Action, e.Target, e.IP, e.Success, e.Details); err != nil {
		l.log.Error("write audit log", "err", err, "action", e.Action)
	}
}

// RecordTx appends an entry in tx, so it commits or rolls back with the change it records. Unlike Record it returns
// the error, which fails the change.
func (l *Log) RecordTx(ctx context.Context, tx pgx.Tx, e Entry) error {
	e = marked(ctx, e)
	if _, err := tx.Exec(ctx, `INSERT INTO audit_log (actor, action, target, ip, success, details)
		VALUES ($1, $2, $3, $4, $5, $6)`, e.Actor, e.Action, e.Target, e.IP, e.Success, e.Details); err != nil {
		return err
	}
	l.log.Info("audit", "actor", Trim(e.Actor), "action", e.Action, "target", Trim(e.Target), "ip", e.IP, "success", e.Success)
	return nil
}

// Filter selects entries. Zero fields do not filter.
type Filter struct {
	Actor  string
	Action string
	// Target matches a prefix of the target.
	Target string
	Since  time.Time
	Until  time.Time
	// Before pages backwards: only entries with an id below it.
	Before int64
	Limit  int
}

// List returns matching entries, newest first.
func (l *Log) List(ctx context.Context, f Filter) ([]Entry, error) {
	if f.Limit <= 0 || f.Limit > 10000 {
		f.Limit = 10000
	}
	var since, until *time.Time
	if !f.Since.IsZero() {
		since = &f.Since
	}
	if !f.Until.IsZero() {
		until = &f.Until
	}
	rows, err := l.pool.Query(ctx, `SELECT id, at, actor, action, target, ip, success, details FROM audit_log
		WHERE ($1 = '' OR actor = $1) AND ($2 = '' OR action = $2 OR starts_with(action, $2 || '.'))
		  AND ($3 = '' OR starts_with(target, $3))
		  AND ($4::timestamptz IS NULL OR at >= $4) AND ($5::timestamptz IS NULL OR at < $5)
		  AND ($6 = 0 OR id < $6)
		ORDER BY id DESC LIMIT $7`, f.Actor, f.Action, f.Target, since, until, f.Before, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Target, &e.IP, &e.Success, &e.Details); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// WriteCSV exports entries as CSV with a header row.
func WriteCSV(w io.Writer, entries []Entry) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "at", "actor", "action", "target", "ip", "success", "details"})
	for _, e := range entries {
		d, _ := json.Marshal(e.Details)
		_ = cw.Write([]string{strconv.FormatInt(e.ID, 10), e.At.UTC().Format(time.RFC3339Nano), csvSafe(e.Actor),
			e.Action, csvSafe(e.Target), e.IP, strconv.FormatBool(e.Success), string(d)})
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe defuses spreadsheet formula injection in user-controlled cells.
func csvSafe(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}

// WriteJSONLines exports entries as one JSON object per line.
func WriteJSONLines(w io.Writer, entries []Entry) error {
	enc := json.NewEncoder(w)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}
