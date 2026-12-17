// SPDX-License-Identifier: Apache-2.0

// Package server runs the HTTP server of one Stashyard node: health endpoints now, the API and format routes later.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
)

// readyCheckTimeout bounds the total time /readyz spends on dependency checks.
const readyCheckTimeout = 5 * time.Second

// Checker is a dependency that must be reachable for the node to be ready, such as the database or object store.
type Checker interface {
	Name() string
	Check(ctx context.Context) error
}

// Options configures a Server.
type Options struct {
	Logger            *slog.Logger
	ShutdownTimeout   time.Duration
	ReadHeaderTimeout time.Duration
	// IdleTimeout closes a kept-alive connection that sends no new request for this long; zero keeps them open.
	IdleTimeout time.Duration
	// StallTimeout and StallMinBytes bound a request's transfer: a client that, while the server waits on it,
	// moves fewer than StallMinBytes in StallTimeout is cut off. Zero StallTimeout turns it off.
	StallTimeout  time.Duration
	StallMinBytes int64
	// MaxConnections caps the connections open at once; more wait to be accepted. Zero is no cap.
	MaxConnections int
	// Checkers are run by /readyz. Every one must pass for the node to be ready.
	Checkers []Checker
	// Middleware wraps every request, e.g. to resolve the caller once per request.
	Middleware func(http.Handler) http.Handler
}

// Server is the node's HTTP server.
type Server struct {
	opts     Options
	mux      *http.ServeMux
	draining atomic.Bool
}

// New returns a Server with the health endpoints registered.
func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	s := &Server{opts: opts, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	return s
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	if s.opts.Middleware != nil {
		h = s.opts.Middleware(h)
	}
	return watchdog(h, s.opts.StallTimeout, s.opts.StallMinBytes)
}

// Mux returns the router so the API and formats can register routes.
func (s *Server) Mux() *http.ServeMux { return s.mux }

// AddChecker adds a readiness check. Call it before serving.
func (s *Server) AddChecker(c Checker) { s.opts.Checkers = append(s.opts.Checkers, c) }

// Serve serves on ln until ctx is cancelled, then stops accepting connections and waits up to ShutdownTimeout for
// in-flight requests. It returns nil after a clean shutdown.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: s.opts.ReadHeaderTimeout,
		IdleTimeout:       s.opts.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(s.opts.Logger.Handler(), slog.LevelWarn),
	}

	if s.opts.MaxConnections > 0 {
		ln = limitListener(ln, s.opts.MaxConnections)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	s.opts.Logger.Info("listening", "addr", ln.Addr().String(), "version", buildinfo.Version)

	select {
	case err := <-errc:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	// Report not-ready first so load balancers stop sending new requests while in-flight ones finish.
	s.draining.Store(true)
	s.opts.Logger.Info("shutting down", "timeout", s.opts.ShutdownTimeout.String())

	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.opts.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	s.opts.Logger.Info("stopped")
	return nil
}

type healthResponse struct {
	Status  string            `json:"status"`
	Version string            `json:"version,omitempty"`
	Checks  map[string]string `json:"checks,omitempty"`
}

// handleHealthz is the liveness probe: the process is up and serving HTTP. It never checks dependencies, so a
// database outage does not make an orchestrator restart every node.
func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", Version: buildinfo.Version})
}

// handleReadyz is the readiness probe: dependencies are reachable and the node is not shutting down.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		writeJSON(w, http.StatusServiceUnavailable, healthResponse{Status: "draining"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), readyCheckTimeout)
	defer cancel()

	resp := healthResponse{Status: "ok", Checks: map[string]string{}}
	code := http.StatusOK
	for _, c := range s.opts.Checkers {
		if err := c.Check(ctx); err != nil {
			s.opts.Logger.Warn("readiness check failed", "check", c.Name(), "err", err)
			resp.Checks[c.Name()] = "fail"
			resp.Status = "unavailable"
			code = http.StatusServiceUnavailable
			continue
		}
		resp.Checks[c.Name()] = "ok"
	}
	writeJSON(w, code, resp)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
