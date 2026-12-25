// SPDX-License-Identifier: Apache-2.0

// Package artifactory serves a subset of JFrog Artifactory's REST API under /artifactory, so the JFrog CLI and
// scripts written for Artifactory work against Stashyard (ADR 0020, docs/artifactory.md). It is off unless
// artifactory.enabled is set: then nothing under the prefix is routed.
//
// Under the prefix, and only there:
//
//   - errors are Artifactory's {"errors":[{"status":N,"message":"..."}]}, with the messages of httpx.Message;
//   - credentials are adapted (adapt): X-JFrog-Art-Api carries a Stashyard API key, JFrog keys and tokens are
//     refused with a hint, and the portal's session cookie is ignored;
//   - a repository the caller may not read answers exactly like one that does not exist (notFound);
//   - files (/artifactory/<key>/<path>) are served, deployed and deleted through the formats' own handlers
//     (content.go);
//   - the storage API (api/storage/...) gives file and folder info, listings and properties (storage.go);
//   - AQL (api/search/aql) searches files (search.go, internal/artifactory/aql), and so do the quick searches
//     (api/search/artifact, gavc, prop and checksum; quick.go), through the same scan;
//   - build info (PUT api/build) is recorded as a Stashyard build through the native API (build.go);
//   - api/security/token creates a short-lived Stashyard API key through the native API (token.go);
//   - api/copy and api/move copy and move files through the formats' handlers (copy.go).
package artifactory

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/ratelimit"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Prefix is where the API is served.
const Prefix = "/artifactory"

// Options configures a Handler.
type Options struct {
	Repos *repo.Store
	Auth  *auth.Service
	// PublicURL is server.publicURL, which the repositories' URLs are made from.
	PublicURL string
	// Version is the Artifactory version reported (artifactory.version).
	Version string
	// Aliases maps Artifactory keys to Stashyard repository names (artifactory.aliases).
	Aliases map[string]string
	Log     *slog.Logger
	// Services are the formats' services, and Handlers the formats' handlers by name (format.Mount): files are
	// served, deployed and deleted through them.
	Services *format.Services
	Handlers map[string]http.Handler
	// FolderDeleteMax is the most files a DELETE of a folder removes (artifactory.folderDelete.maxFiles), and a
	// change of properties under a folder changes.
	FolderDeleteMax int
	// ListingMax is the most entries a storage listing or folder info holds (artifactory.listing.maxEntries).
	ListingMax int
	// ListingTimeout bounds a whole listing or folder info, every statement of it (artifactory.listing.timeout);
	// zero takes the default.
	ListingTimeout time.Duration
	// AQLMaxQuery, AQLMaxResults and AQLTimeout bound api/search/aql (artifactory.aql); zero takes the default.
	AQLMaxQuery   int
	AQLMaxResults int
	AQLTimeout    time.Duration
	// RatePerSecond and RateBurst limit each caller's requests under the prefix (artifactory.rate); a zero
	// RatePerSecond limits nothing. SearchRatePerSecond and SearchRateBurst limit its requests to api/search/*
	// (artifactory.search.rate); zero takes the default.
	RatePerSecond, RateBurst             int
	SearchRatePerSecond, SearchRateBurst int
	// Builds serves the native POST /api/v1/builds (the server's mux): PUT api/build records build info through it.
	// Nil, api/build answers 404.
	Builds http.Handler
	// Tokens serves the native POST /api/v1/tokens (the server's mux): POST api/security/token creates keys through
	// it. Nil, api/security/token answers 404.
	Tokens http.Handler
}

// Handler serves the API.
type Handler struct {
	opts Options
	// get, exists, allowed, list and byDigest are opts.Repos.Get, opts.Repos.Exists, opts.Auth.Allowed,
	// opts.Repos.List and opts.Services.Artifacts.ByDigest; tests replace them (and bySHA1) to see the steps a lookup
	// takes.
	get      func(ctx context.Context, name string) (*repo.Repository, error)
	exists   func(ctx context.Context, name string) (bool, error)
	allowed  func(ctx context.Context, p *auth.Principal, rp *repo.Repository, path string, action auth.Action) (bool, error)
	list     func(ctx context.Context) ([]*repo.Repository, error)
	byDigest func(ctx context.Context, digest string, repoIDs []int64, limit int) ([]*artifact.Artifact, error)
	// bySHA1 is opts.Services.Artifacts.BySHA1.
	bySHA1 func(ctx context.Context, sha1s []string, repoIDs []int64, limit int) ([]*artifact.Artifact, error)
	// allowedEverywhere is opts.Auth.AllowedEverywhere; nil (tests) checks every path.
	allowedEverywhere func(ctx context.Context, p *auth.Principal, rp *repo.Repository, action auth.Action) (bool, error)
	// rate and searchRate are the rate limits; nil (no Auth, in tests) limits nothing.
	rate, searchRate *ratelimit.Limiter
	// listRows is the most files a listing reads in one statement (listStatementRows; lower in tests).
	listRows int
}

// New returns a Handler.
func New(opts Options) *Handler {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	opts.PublicURL = strings.TrimSuffix(opts.PublicURL, "/")
	h := &Handler{opts: opts, listRows: listStatementRows}
	if opts.Repos != nil {
		h.get, h.exists, h.list = opts.Repos.Get, opts.Repos.Exists, opts.Repos.List
	}
	if opts.Services != nil && opts.Services.Artifacts != nil {
		h.byDigest, h.bySHA1 = opts.Services.Artifacts.ByDigest, opts.Services.Artifacts.BySHA1
	}
	if opts.Auth != nil {
		h.allowed, h.allowedEverywhere = opts.Auth.Allowed, opts.Auth.AllowedEverywhere
		h.rate = ratelimit.New(float64(opts.RatePerSecond), opts.RateBurst) // nil, limiting nothing, at 0
		h.searchRate = ratelimit.New(float64(orDefault(opts.SearchRatePerSecond, defaultSearchRate)),
			orDefault(opts.SearchRateBurst, defaultSearchBurst))
	}
	return h
}

// Register routes the prefix to the API. Call it only when the API is enabled: without it, every path under the
// prefix answers the router's generic 404, and no code of this package runs.
func (h *Handler) Register(mux *http.ServeMux) {
	// Literal patterns (the value of Prefix), so the authorization matrix test sees them.
	mux.Handle("/artifactory/", h)
	mux.Handle("/artifactory", h)
}

// endpoint is one route of the API: the methods it answers and its handler.
type endpoint struct {
	methods []string
	serve   func(h *Handler, w http.ResponseWriter, r *http.Request, rest string)
}

// routes maps a path under the prefix to its endpoint. A path ending in "/" takes the rest of the path, which the
// handler gets as rest.
var routes = map[string]endpoint{
	"/api/system/ping":       {[]string{http.MethodGet, http.MethodHead}, (*Handler).ping},
	"/api/system/version":    {[]string{http.MethodGet, http.MethodHead}, (*Handler).version},
	"/api/v1/uploads/config": {[]string{http.MethodGet, http.MethodHead}, (*Handler).uploadsConfig},
	"/api/repositories":      {[]string{http.MethodGet, http.MethodHead}, (*Handler).listRepositories},
	"/api/repositories/":     {[]string{http.MethodGet, http.MethodHead}, (*Handler).getRepository},
	"/api/storage/": {[]string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete},
		(*Handler).storage},
	"/api/search/aql":      {[]string{http.MethodPost}, (*Handler).aqlSearch},
	"/api/build":           {[]string{http.MethodPut}, (*Handler).publishBuild},
	"/api/search/artifact": {[]string{http.MethodGet, http.MethodHead}, (*Handler).artifactSearch},
	"/api/search/gavc":     {[]string{http.MethodGet, http.MethodHead}, (*Handler).gavcSearch},
	"/api/search/prop":     {[]string{http.MethodGet, http.MethodHead}, (*Handler).propSearch},
	"/api/search/checksum": {[]string{http.MethodGet, http.MethodHead}, (*Handler).checksumSearch},
	"/api/security/token":  {[]string{http.MethodPost}, (*Handler).createToken},
	"/api/security/encryptedPassword": {[]string{http.MethodGet, http.MethodHead},
		(*Handler).encryptedPassword},
	"/api/copy/": {[]string{http.MethodPost}, (*Handler).copyFiles},
	"/api/move/": {[]string{http.MethodPost}, (*Handler).moveFiles},
}

// searchLimited reports whether a request to p, an escaped path under the prefix, counts against the search rate
// limit: searches, and the requests that search or write many files, or create keys.
func searchLimited(p string) bool {
	return strings.HasPrefix(p, "/api/search/") || strings.HasPrefix(p, "/api/copy/") ||
		strings.HasPrefix(p, "/api/move/") || p == "/api/build" || p == "/api/security/token"
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secure(w.Header()) // before anything is written, whatever answers
	r, err := adapt(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	// The adapted credentials are resolved afresh: the request's principal is memoised per request.
	h.opts.Auth.Middleware(http.HandlerFunc(h.route)).ServeHTTP(w, r)
}

func (h *Handler) route(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.EscapedPath(), Prefix)
	if h.limited(w, r, searchLimited(p)) {
		return
	}
	ep, rest, ok := lookup(p)
	if !ok {
		if p != "/api" && !strings.HasPrefix(p, "/api/") {
			h.file(w, r, p) // /<key>/<path>: files
			return
		}
		// Everything under api/ not served: the same answer whatever the path names, so it tells nothing about
		// repositories.
		h.fail(w, errNotFound)
		return
	}
	allowed := false
	for _, m := range ep.methods {
		allowed = allowed || r.Method == m
	}
	if !allowed {
		w.Header().Set("Allow", strings.Join(ep.methods, ", "))
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ep.serve(h, w, r, rest)
}

// lookup finds the endpoint of p, an escaped path under the prefix.
func lookup(p string) (endpoint, string, bool) {
	if ep, ok := routes[p]; ok && !strings.HasSuffix(p, "/") {
		return ep, "", true
	}
	for pattern, ep := range routes {
		if rest, ok := strings.CutPrefix(p, pattern); ok && strings.HasSuffix(pattern, "/") && rest != "" {
			return ep, rest, true
		}
	}
	return endpoint{}, "", false
}

// pathSegment decodes one escaped path segment: a single segment, decoded once, with no encoded slash.
func pathSegment(escaped string) (string, bool) {
	if escaped == "" || strings.Contains(escaped, "/") || strings.Contains(strings.ToLower(escaped), "%2f") {
		return "", false
	}
	s, err := url.PathUnescape(escaped)
	return s, err == nil && s != ""
}
