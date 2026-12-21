// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// maxImport bounds an uploaded OSV export.
const maxImport = 4 << 30

func (a *api) registerVuln(mux *http.ServeMux) {
	if a.Vuln == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/vulnerabilities/status", a.vulnStatus)
	mux.HandleFunc("POST /api/v1/vulnerabilities/refresh", a.vulnRefresh)
	mux.HandleFunc("POST /api/v1/vulnerabilities/import", a.vulnImport)
	mux.HandleFunc("GET /api/v1/vulnerabilities/advisories/{id}", a.vulnAdvisory)
	mux.HandleFunc("GET /api/v1/vulnerabilities/packages", a.vulnPackage)
	mux.HandleFunc("GET /api/v1/vulnerabilities/exceptions", a.listExceptions)
	mux.HandleFunc("POST /api/v1/vulnerabilities/exceptions", a.createException)
	mux.HandleFunc("GET /api/v1/vulnerabilities/exceptions/{id}", a.getException)
	mux.HandleFunc("DELETE /api/v1/vulnerabilities/exceptions/{id}", a.deleteException)
	mux.HandleFunc("GET /api/v1/vulnerabilities/events", a.vulnEvents)
	mux.HandleFunc("GET /api/v1/vulnerabilities/events/summary", a.vulnEventSummary)
	mux.HandleFunc("GET /api/v1/repositories/{name}/vulnerabilities", a.repoVulnReport)
	mux.HandleFunc("GET /api/v1/repositories/{name}/vulnerabilities/check", a.repoVulnCheck)
	mux.HandleFunc("GET /api/v1/repositories/{name}/sbom", a.repoSBOM)
}

type vulnStatus struct {
	Generation int64       `json:"generation"`
	Feeds      []vuln.Feed `json:"feeds"`
	// Policy is the global policy as it applies to a local repository.
	Policy     vuln.Policy `json:"policy"`
	MinAge     string      `json:"minAge,omitempty"`
	Severities []string    `json:"severityLevels"`
}

// vulnStatus shows the advisory database state and the global policy to any signed-in user.
func (a *api) vulnStatus(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Auth.Authenticated(r); err != nil {
		a.fail(w, err)
		return
	}
	st := a.Vuln.Store()
	gen, err := st.Generation(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	feeds, err := st.Feeds(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	pol := a.Vuln.Policy(&repo.Repository{Kind: repo.Local})
	out := vulnStatus{Generation: gen, Feeds: feeds, Policy: pol, Severities: vuln.Severities}
	if pol.MinAge > 0 {
		out.MinAge = pol.MinAge.String()
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (a *api) enqueueJob(r *http.Request, kind string) (int64, bool, error) {
	id, queued, err := jobs.Enqueue(r.Context(), a.Pool, kind, struct{}{}, jobs.EnqueueOptions{UniqueKey: kind})
	if err == nil && a.Kick != nil {
		a.Kick()
	}
	return id, queued, err
}

func (a *api) vulnRefresh(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	id, queued, err := a.enqueueJob(r, vuln.RefreshJobKind)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "vulnerabilities.refresh", "", nil)
	httpx.JSON(w, http.StatusAccepted, gcResponse{Queued: queued, JobID: id})
}

type importResult struct {
	Feed       string `json:"feed"`
	Advisories int    `json:"advisories"`
}

// vulnImport imports an OSV export zip uploaded by an admin, for air-gapped installs: POST ?feed=<ecosystem>.
func (a *api) vulnImport(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	feed := r.URL.Query().Get("feed")
	n, err := a.Vuln.Store().ImportUpload(r.Context(), feed, r.Body, maxImport)
	if err != nil {
		a.fail(w, err)
		return
	}
	if _, _, err := a.enqueueJob(r, vuln.ReevaluateJobKind); err != nil {
		a.Log.Warn("enqueue re-evaluation", "err", err)
	}
	a.audit(r, "vulnerabilities.import", feed, map[string]any{"advisories": n})
	httpx.JSON(w, http.StatusOK, importResult{Feed: feed, Advisories: n})
}

func (a *api) vulnAdvisory(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Auth.Authenticated(r); err != nil {
		a.fail(w, err)
		return
	}
	adv, err := a.Vuln.Store().GetAdvisory(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, adv)
}

type packageFindings struct {
	Package  vuln.Package   `json:"package"`
	Findings []vuln.Finding `json:"findings"`
}

// vulnPackage lists the known vulnerabilities of a package version: GET ?purl=pkg:npm/lodash@4.17.20.
func (a *api) vulnPackage(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Auth.Authenticated(r); err != nil {
		a.fail(w, err)
		return
	}
	pkg, err := vuln.ParsePURL(r.URL.Query().Get("purl"))
	if err != nil {
		a.fail(w, fmt.Errorf("%w: %w", httpx.ErrBadRequest, err))
		return
	}
	fs, err := a.Vuln.Findings(r.Context(), pkg)
	if err != nil {
		a.fail(w, err)
		return
	}
	if fs == nil {
		fs = []vuln.Finding{}
	}
	httpx.JSON(w, http.StatusOK, packageFindings{Package: pkg, Findings: fs})
}

// mayManageExceptions checks the scan-exception permission for an exception's repository; "*" needs an admin.
func (a *api) mayManageExceptions(r *http.Request, repository string) error {
	return a.mayGrantExceptions(r, repository, nil)
}

// mayGrantExceptions checks that the caller may create (or approve) an exception waiving rules: as
// mayManageExceptions, and an admin for "*" or to accept a known malicious package.
func (a *api) mayGrantExceptions(r *http.Request, repository string, rules []string) error {
	if vuln.WaivesMalicious(rules) {
		err := a.Auth.Admin(r)
		if errors.Is(err, auth.ErrForbidden) {
			err = fmt.Errorf("%w: only an administrator may accept a known malicious package", auth.ErrForbidden)
		}
		return err
	}
	if repository == "*" {
		return a.Auth.Admin(r)
	}
	rp, err := a.Repos.Get(r.Context(), repository)
	if err != nil {
		return err
	}
	// An exception applies to the whole repository, so a grant limited to some paths does not suffice.
	return a.Auth.AuthorizeEverywhere(r, rp, auth.ScanException)
}

type exceptionList struct {
	Exceptions []*vuln.Exception `json:"exceptions"`
}

// listExceptions returns the exceptions of repositories the caller can read in full, and global ones.
func (a *api) listExceptions(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	all, err := a.Vuln.Store().ListExceptions(r.Context(), r.URL.Query().Get("expired") == "true")
	if err != nil {
		a.fail(w, err)
		return
	}
	out := exceptionList{Exceptions: []*vuln.Exception{}}
	for _, e := range all {
		if e.Repository != "*" {
			rp, err := a.Repos.Get(r.Context(), e.Repository)
			if err != nil {
				if !p.IsAdmin() {
					continue
				}
			} else if ok, err := a.Auth.AllowedEverywhere(r.Context(), p, rp, auth.Read); err != nil || !ok {
				// An exception applies to the whole repository, as do the events: so does reading it.
				continue
			}
		}
		out.Exceptions = append(out.Exceptions, e)
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (a *api) createException(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	var in vuln.Exception
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.mayGrantExceptions(r, in.Repository, in.Rules); err != nil {
		a.fail(w, err)
		return
	}
	e, err := a.Vuln.Store().CreateException(r.Context(), &in, p.Name(), a.Vuln.ExceptionMaxLifetime())
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "vulnerabilities.exception.create", e.Repository, map[string]any{"exception": e.ID,
		"package": e.Package, "versions": e.Versions, "digest": e.Digest, "advisories": e.Advisories,
		"rules": e.Rules, "reason": e.Reason, "expiresAt": e.ExpiresAt, "malicious": vuln.WaivesMalicious(e.Rules)})
	httpx.JSON(w, http.StatusCreated, e)
}

func (a *api) exceptionFromPath(w http.ResponseWriter, r *http.Request) (*vuln.Exception, bool) {
	if _, err := a.Auth.Authenticated(r); err != nil {
		a.fail(w, err)
		return nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		a.fail(w, fmt.Errorf("exception %w", vuln.ErrNotFound))
		return nil, false
	}
	e, err := a.Vuln.Store().GetException(r.Context(), id)
	if err != nil {
		a.fail(w, err)
		return nil, false
	}
	return e, true
}

func (a *api) getException(w http.ResponseWriter, r *http.Request) {
	e, ok := a.exceptionFromPath(w, r)
	if !ok {
		return
	}
	if e.Repository != "*" {
		rp, err := a.Repos.Get(r.Context(), e.Repository)
		if err == nil {
			err = a.Auth.AuthorizeEverywhere(r, rp, auth.Read) // as listExceptions
		} else if errors.Is(err, repo.ErrNotFound) {
			err = a.Auth.Admin(r)
		}
		if err != nil {
			a.fail(w, err)
			return
		}
	}
	httpx.JSON(w, http.StatusOK, e)
}

func (a *api) deleteException(w http.ResponseWriter, r *http.Request) {
	e, ok := a.exceptionFromPath(w, r)
	if !ok {
		return
	}
	err := a.mayManageExceptions(r, e.Repository)
	if errors.Is(err, repo.ErrNotFound) {
		err = a.Auth.Admin(r) // the repository is gone: only admins clean up
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	if err := a.Vuln.Store().DeleteException(r.Context(), e.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "vulnerabilities.exception.delete", e.Repository, map[string]any{"exception": e.ID, "package": e.Package})
	w.WriteHeader(http.StatusNoContent)
}

// eventsAccess checks that the caller may see events: admins for all, readers for one repository. private
// reports whether they may also see who downloaded and from where (admins, and managers of the repository).
func (a *api) eventsAccess(r *http.Request, repository string) (private bool, err error) {
	if repository == "" {
		return true, a.Auth.Admin(r)
	}
	rp, err := a.Repos.Get(r.Context(), repository)
	if err != nil {
		return false, err
	}
	// Events cover every path of the repository, so a grant limited to some paths does not suffice.
	if err := a.Auth.AuthorizeEverywhere(r, rp, auth.Read); err != nil {
		return false, err
	}
	return a.Auth.AuthorizeEverywhere(r, rp, auth.Manage) == nil, nil
}

func parseSince(s string, def time.Duration) (time.Time, error) {
	if s == "" {
		return time.Now().Add(-def), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: since must be an RFC 3339 time", httpx.ErrBadRequest)
	}
	return t, nil
}

type eventList struct {
	Events []vuln.Event `json:"events"`
	Next   int64        `json:"next,omitempty"`
}

func (a *api) vulnEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	private, err := a.eventsAccess(r, q.Get("repository"))
	if err != nil {
		a.fail(w, err)
		return
	}
	since, err := parseSince(q.Get("since"), 30*24*time.Hour)
	if err != nil {
		a.fail(w, err)
		return
	}
	f := vuln.EventFilter{Repository: q.Get("repository"), Outcome: q.Get("outcome"), Since: since, Limit: 100}
	if s := q.Get("before"); s != "" {
		if f.Before, err = strconv.ParseInt(s, 10, 64); err != nil {
			a.fail(w, fmt.Errorf("%w: before must be an event id", httpx.ErrBadRequest))
			return
		}
	}
	if s := q.Get("limit"); s != "" {
		if f.Limit, err = strconv.Atoi(s); err != nil || f.Limit < 1 || f.Limit > 1000 {
			a.fail(w, fmt.Errorf("%w: limit must be 1-1000", httpx.ErrBadRequest))
			return
		}
	}
	evs, err := a.Vuln.Store().Events(r.Context(), f)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !private {
		for i := range evs {
			evs[i].Actor, evs[i].IP = "", ""
		}
	}
	out := eventList{Events: evs}
	if len(evs) == f.Limit {
		out.Next = evs[len(evs)-1].ID
	}
	httpx.JSON(w, http.StatusOK, out)
}

type eventSummary struct {
	Interval string        `json:"interval"`
	Buckets  []vuln.Bucket `json:"buckets"`
}

// vulnEventSummary counts blocked and reported downloads per hour or day, for the dashboard.
func (a *api) vulnEventSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if _, err := a.eventsAccess(r, q.Get("repository")); err != nil {
		a.fail(w, err)
		return
	}
	interval := q.Get("interval")
	if interval == "" {
		interval = "day"
	}
	since, err := parseSince(q.Get("since"), 30*24*time.Hour)
	if err != nil {
		a.fail(w, err)
		return
	}
	bs, err := a.Vuln.Store().EventSummary(r.Context(), q.Get("repository"), interval, since)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, eventSummary{Interval: interval, Buckets: bs})
}

// readableRepo loads the repository named in the path and checks read permission.
func (a *api) readableRepo(w http.ResponseWriter, r *http.Request) (*repo.Repository, bool) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.Authorize(r, rp, "", auth.Read)
	}
	if err != nil {
		a.fail(w, err)
		return nil, false
	}
	return rp, true
}

// readablePaths returns the filter that keeps a report or SBOM to the paths the caller may read in rp: nil if they
// may read all of it, as most callers can.
func (a *api) readablePaths(r *http.Request, rp *repo.Repository) (func(string) bool, error) {
	p, err := a.Auth.Principal(r)
	if err != nil {
		return nil, err
	}
	everywhere, err := a.Auth.AllowedEverywhere(r.Context(), p, rp, auth.Read)
	if err != nil || everywhere {
		return nil, err
	}
	ctx := r.Context()
	return func(path string) bool {
		ok, err := a.Auth.Allowed(ctx, p, rp, path, auth.Read)
		return err == nil && ok
	}, nil
}

type vulnReport struct {
	Repository string           `json:"repository"`
	Policy     vuln.Policy      `json:"policy"`
	Artifacts  []vuln.ReportRow `json:"artifacts"`
	Next       string           `json:"next,omitempty"`
}

// repoVulnReport lists the repository's artifacts with their vulnerabilities: ?status=failed, ?format=csv.
func (a *api) repoVulnReport(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.readableRepo(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := 100
	format := q.Get("format")
	if format == "csv" {
		limit = 1000
	} else if format != "" && format != "json" {
		a.fail(w, fmt.Errorf("%w: format must be json or csv", httpx.ErrBadRequest))
		return
	}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1000 {
			a.fail(w, fmt.Errorf("%w: limit must be 1-1000", httpx.ErrBadRequest))
			return
		}
		limit = n
	}
	filter := vuln.ReportFilter{FailedOnly: q.Get("status") == vuln.StatusFailed, Package: q.Get("package")}
	var err error
	if filter.Readable, err = a.readablePaths(r, rp); err != nil {
		a.fail(w, err)
		return
	}
	if format == "csv" {
		h := w.Header()
		h.Set("Content-Type", "text/csv; charset=utf-8")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Disposition", `attachment; filename="`+rp.Name+`-vulnerabilities.csv"`)
		a.stream(w, r, func(out io.Writer) error { return a.Vuln.WriteReport(r.Context(), out, rp, filter) })
		return
	}
	rows, err := a.Vuln.Report(r.Context(), rp, q.Get("after"), limit, filter)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := vulnReport{Repository: rp.Name, Policy: a.Vuln.Policy(rp), Artifacts: rows}
	if len(rows) == limit {
		out.Next = rows[len(rows)-1].Path
	}
	httpx.JSON(w, http.StatusOK, out)
}

// repoVulnCheck evaluates an artifact (?path=) or a package version (?purl=) against the repository's policy, as
// a download would be, whatever the mode. This is the page blocked clients link to.
func (a *api) repoVulnCheck(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.readableRepo(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var subject vuln.Subject
	switch {
	case q.Get("purl") != "":
		pkg, err := vuln.ParsePURL(q.Get("purl"))
		if err != nil {
			a.fail(w, fmt.Errorf("%w: %w", httpx.ErrBadRequest, err))
			return
		}
		subject = vuln.Subject{Repository: rp.Name, Package: &pkg}
	case q.Get("path") != "":
		art, err := a.findArtifact(r, rp, q.Get("path"), 0)
		if err != nil {
			a.fail(w, err)
			return
		}
		subject = vuln.SubjectOf(rp, art)
	default:
		a.fail(w, fmt.Errorf("%w: give path or purl", httpx.ErrBadRequest))
		return
	}
	d, err := a.Vuln.Evaluate(r.Context(), rp, subject)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, d)
}

// findArtifact looks up a stored artifact in rp, or in the members of a virtual repository the caller can read.
// It never contacts an upstream.
func (a *api) findArtifact(r *http.Request, rp *repo.Repository, path string, depth int) (*artifact.Artifact, error) {
	if err := a.Auth.Authorize(r, rp, path, auth.Read); err != nil {
		return nil, err
	}
	if rp.Kind != repo.Virtual {
		return a.Artifacts.Get(r.Context(), rp.ID, path)
	}
	if depth < 5 {
		for _, name := range rp.Virtual.Members {
			m, err := a.Repos.Get(r.Context(), name)
			if err != nil {
				continue
			}
			if art, err := a.findArtifact(r, m, path, depth+1); err == nil {
				return art, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, path)
}

// sbomFileName matches what a download file name should not hold.
var sbomFileName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// repoSBOM serves the repository's SBOM: every artifact with package coordinates, or with ?package= one package
// (all versions, or one with @version), or with ?path= one artifact.
func (a *api) repoSBOM(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.readableRepo(w, r)
	if !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = vuln.CycloneDX
	}
	if format != vuln.CycloneDX && format != vuln.SPDX {
		a.fail(w, fmt.Errorf("%w: format must be cyclonedx or spdx", httpx.ErrBadRequest))
		return
	}
	q := r.URL.Query()
	filter := vuln.ReportFilter{Package: q.Get("package"), Path: q.Get("path")}
	if filter.Path != "" {
		if err := a.Auth.Authorize(r, rp, filter.Path, auth.Read); err != nil {
			a.fail(w, err)
			return
		}
	}
	var err error
	if filter.Readable, err = a.readablePaths(r, rp); err != nil {
		a.fail(w, err)
		return
	}
	ctype := "application/vnd.cyclonedx+json"
	if format == vuln.SPDX {
		ctype = "application/spdx+json"
	}
	file := rp.Name
	if subject := filter.Path + filter.Package; subject != "" {
		file += "-" + sbomFileName.ReplaceAllString(subject, "_")
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="`+file+`-sbom-`+format+`.json"`)
	a.stream(w, r, func(out io.Writer) error { return a.Vuln.WriteSBOM(r.Context(), out, rp, format, filter) })
}

// reportCompleteTrailer is the HTTP trailer a streamed download ends with once all of it is written: proof of a
// complete file where an aborted response cannot be told from a complete one (an HTTP/1.0 hop without chunks).
const reportCompleteTrailer = "X-Report-Complete"

// stream serves a download that write produces as it goes (a report or SBOM of any size), with the headers the
// caller set (its Content-Type, X-Content-Type-Options and Content-Disposition). The status and headers are sent
// with the first 64 KiB, so an error before then is an ordinary error response: Content-Disposition is dropped and
// the error's own Content-Type replaces the caller's. An error after them can no longer change the status: the
// handler aborts the response instead, so the client sees a broken transfer (no final chunk with HTTP/1.1, a
// reset stream with HTTP/2), never a short file that looks complete. A download written in full ends with the
// trailer X-Report-Complete: true.
func (a *api) stream(w http.ResponseWriter, r *http.Request, write func(io.Writer) error) {
	w.Header().Set("Trailer", reportCompleteTrailer)
	bw := bufio.NewWriterSize(w, 64<<10)
	cw := &countingWriter{w: bw}
	err := write(cw)
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		w.Header().Set(reportCompleteTrailer, "true")
		return
	}
	if cw.n == int64(bw.Buffered()) { // nothing has left the buffer: the response has not started
		w.Header().Del("Trailer")
		w.Header().Del("Content-Disposition")
		a.fail(w, err)
		return
	}
	if r.Context().Err() == nil {
		a.Log.Warn("download aborted after it started", "path", r.URL.Path, "err", err)
	}
	panic(http.ErrAbortHandler)
}

// countingWriter counts the bytes written through it.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
