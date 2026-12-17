// SPDX-License-Identifier: Apache-2.0

// Package format defines the interface each package format implements (ADR 0007) and the services the core
// gives it. A format lives in internal/formats/<name> and is registered in internal/formats/all.
package format

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Services is everything the core offers a format. Formats never use SQL or the storage driver directly.
type Services struct {
	Repos     *repo.Store
	Artifacts *artifact.Store
	Blobs     *blob.Store
	Fetcher   *remote.Fetcher
	Auth      auth.Authorizer
	Audit     auth.Auditor
	// Gate is the vulnerability gate; ServeArtifact consults it. Nil disables it (tests).
	Gate *vuln.Gate
	Log  *slog.Logger
	// PublicURL is the server's external base URL, for links formats put in metadata (npm tarball URLs). Empty
	// means the request's own scheme and host.
	PublicURL string
	// TrustProxyHeaders takes the scheme from X-Forwarded-Proto when PublicURL is empty.
	TrustProxyHeaders bool
	// Pool backs Lock.
	Pool *pgxpool.Pool
	// MaxLFSObjectSize caps one Git LFS object fetched from an upstream; 0 means no cap (tests).
	MaxLFSObjectSize int64
	// MaxPodUnpacked caps what an uploaded CocoaPods .tar.gz decompresses to while its podspec is looked for
	// (formats.cocoapods.maxUnpackedSize); 0 takes the default.
	MaxPodUnpacked int64

	// memo remembers, for a while, which repositories are replicas and the package URLs derived for a replica's
	// artifacts, which are not recorded (Recordable): without it, every download of such an artifact would look its
	// repository up and read the package again.
	memoMu sync.Mutex
	memo   *recordMemo
	// repository, if set (tests), replaces the repository lookup of Recordable.
	repository func(ctx context.Context, repoID int64) (*repo.Repository, error)
}

// Lock runs fn while holding a cluster-wide lock named by parts, for read-modify-write of format metadata (npm
// dist-tags). Waiting holds no database connection (it polls a try-lock), so however many requests queue for one
// lock, the holder can still get the connections fn needs. Without a pool (tests), fn runs unlocked.
func (s *Services) Lock(ctx context.Context, fn func(ctx context.Context) error, parts ...string) error {
	if s.Pool == nil {
		return fn(ctx)
	}
	key := db.LockKey(parts...)
	wait := 10 * time.Millisecond
	for {
		acquired, err := db.TryLock(ctx, s.Pool, key, func(ctx context.Context, _ *pgxpool.Conn) error { return fn(ctx) })
		if err != nil || acquired {
			return err
		}
		select {
		case <-time.After(wait + rand.N(wait)): // #nosec G404 -- jitter, not security
		case <-ctx.Done():
			return ctx.Err()
		}
		wait = min(2*wait, 250*time.Millisecond)
	}
}

// BaseURL returns the URL clients reach the server at, without a trailing slash.
func (s *Services) BaseURL(r *http.Request) string {
	if s.PublicURL != "" {
		return strings.TrimSuffix(s.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := r.Header.Get("X-Forwarded-Proto"); s.TrustProxyHeaders && (p == "http" || p == "https") {
		scheme = p
	}
	return scheme + "://" + r.Host
}

// Format is a package format.
type Format interface {
	// Name is the format's identifier, used in repository definitions and as its URL prefix: /<name>/...
	Name() string
	// Handler serves the format's client protocol. It receives requests with the "/<name>" prefix stripped.
	Handler(svc *Services) http.Handler
}

// RootMounter is implemented by formats whose clients insist on fixed paths at the server root, such as the
// registry API at /v2/. Each pattern is registered on the server's mux with the handler, without stripping a prefix.
type RootMounter interface {
	RootPatterns() []string
}

// Lister is implemented by formats that store internal folders users should not browse, such as the manifests
// and layers behind container image tags. Portal listings and search leave out folders with these names.
type Lister interface {
	HiddenFolders() []string
}

// SealedFile is a file a format stores in its repositories sealed with the secrets key (secret.Box), such as a
// signing key. "stashyard admin rewrap" re-wraps it under Lock, which every writer of the file must hold too.
type SealedFile struct {
	// Path is the file's path in each repository of the format.
	Path string
	// Lock returns the parts of the cluster-wide lock (Services.Lock) writers of the file in the named repository
	// hold.
	Lock func(repository string) []string
}

// Sealer is implemented by formats that store SealedFiles.
type Sealer interface {
	SealedFiles() []SealedFile
}

// Hidden reports whether path, in a repository of the named format, is inside a hidden folder.
func Hidden(formatName, path string) bool {
	for _, h := range hiddenFolders(formatName) {
		if strings.HasPrefix(path, h+"/") || strings.Contains(path, "/"+h+"/") {
			return true
		}
	}
	return false
}

// HiddenFolder reports whether a folder named name is hidden in repositories of the named format.
func HiddenFolder(formatName, name string) bool {
	for _, h := range hiddenFolders(formatName) {
		if name == h {
			return true
		}
	}
	return false
}

// HiddenFolders returns the names of the folders hidden in repositories of the named format (see Hidden), for
// queries that leave their paths out.
func HiddenFolders(formatName string) []string {
	return append([]string(nil), hiddenFolders(formatName)...)
}

func hiddenFolders(formatName string) []string {
	mu.RLock()
	f := registry[formatName]
	mu.RUnlock()
	if l, ok := f.(Lister); ok {
		return l.HiddenFolders()
	}
	return nil
}

var (
	mu       sync.RWMutex
	registry = map[string]Format{}
)

// Register adds a format. It panics on duplicates, which are programming errors.
func Register(f Format) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[f.Name()]; dup {
		panic("format registered twice: " + f.Name())
	}
	registry[f.Name()] = f
}

// Known reports whether a format is registered.
func Known(name string) bool {
	mu.RLock()
	defer mu.RUnlock()
	_, ok := registry[name]
	return ok
}

// Lookup returns the registered format of that name.
func Lookup(name string) (Format, bool) {
	mu.RLock()
	defer mu.RUnlock()
	f, ok := registry[name]
	return f, ok
}

// All returns the registered formats ordered by name.
func All() []Format {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Format, 0, len(registry))
	for _, f := range registry {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Mount registers every format's handler on mux under /<name>/, and at the root patterns of RootMounters. It
// returns the handlers by format name (each takes the path without the /<name> prefix), so other APIs can serve
// requests through exactly the same handlers.
func Mount(mux *http.ServeMux, svc *Services) map[string]http.Handler {
	handlers := map[string]http.Handler{}
	for _, f := range All() {
		prefix := "/" + f.Name()
		h := labelled(f.Name(), nosniff(f.Handler(svc)))
		handlers[f.Name()] = h
		mux.Handle(prefix+"/", http.StripPrefix(prefix, h))
		if rm, ok := f.(RootMounter); ok {
			for _, p := range rm.RootPatterns() {
				mux.Handle(p, h)
			}
		}
	}
	return handlers
}

// labelled records the format serving a request, for the request metrics.
func labelled(name string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metrics.SetFormat(r.Context(), name)
		h.ServeHTTP(w, r)
	})
}

// nosniff stops browsers from guessing a content type for package content, so a file is never rendered as
// something other than what it is served as.
func nosniff(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		h.ServeHTTP(w, r)
	})
}
