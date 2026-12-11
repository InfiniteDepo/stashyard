// SPDX-License-Identifier: Apache-2.0

// Package format defines the interface each package format implements (ADR 0007) and the services the core
// gives it. A format lives in internal/formats/<name> and is registered in internal/formats/all.
package format

import (
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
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

// Mount registers every format's handler on mux under /<name>/, and at the root patterns of RootMounters.
func Mount(mux *http.ServeMux, svc *Services) {
	for _, f := range All() {
		prefix := "/" + f.Name()
		h := f.Handler(svc)
		mux.Handle(prefix+"/", http.StripPrefix(prefix, h))
		if rm, ok := f.(RootMounter); ok {
			for _, p := range rm.RootPatterns() {
				mux.Handle(p, h)
			}
		}
	}
}
