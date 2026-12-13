// SPDX-License-Identifier: Apache-2.0

// Package quota holds the storage limits of a local repository (docs/how-to/storage-quotas.md) and carries a
// soft-limit warning from the artifact store to the response of the request that caused it.
package quota

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/felixge/httpsnoop"
)

// ErrExceeded means a change would take a repository over a hard limit. HTTP answers it with 413.
var ErrExceeded = errors.New("repository storage quota exceeded")

// WarningHeader is the response header that reports an upload leaving the repository over a soft limit.
const WarningHeader = "X-Stashyard-Quota-Warning"

// Limits are a repository's storage limits. Zero means no limit. Bytes count the logical size of the repository's
// artifacts (every artifact at its full size, shared content included); artifacts count files.
type Limits struct {
	// SoftBytes and SoftArtifacts warn: an upload that leaves the repository over one is stored, and reported.
	SoftBytes     int64 `json:"softBytes,omitempty" yaml:"softBytes"`
	SoftArtifacts int64 `json:"softArtifacts,omitempty" yaml:"softArtifacts"`
	// HardBytes and HardArtifacts refuse an upload that would take the repository over one.
	HardBytes     int64 `json:"hardBytes,omitempty" yaml:"hardBytes"`
	HardArtifacts int64 `json:"hardArtifacts,omitempty" yaml:"hardArtifacts"`
}

// Validate checks the limits' values. A soft limit above the hard one would never warn before the refusals.
func (l *Limits) Validate() error {
	for _, v := range []int64{l.SoftBytes, l.SoftArtifacts, l.HardBytes, l.HardArtifacts} {
		if v < 0 {
			return errors.New("quota limits must not be negative")
		}
	}
	if l.SoftBytes > 0 && l.HardBytes > 0 && l.SoftBytes > l.HardBytes {
		return errors.New("quota.softBytes must not be above quota.hardBytes")
	}
	if l.SoftArtifacts > 0 && l.HardArtifacts > 0 && l.SoftArtifacts > l.HardArtifacts {
		return errors.New("quota.softArtifacts must not be above quota.hardArtifacts")
	}
	return nil
}

// IsZero reports whether no limit is set.
func (l *Limits) IsZero() bool { return l == nil || *l == Limits{} }

// Usage is what a change leaves a repository holding.
type Usage struct {
	Bytes     int64
	Artifacts int64
}

// Check returns ErrExceeded if usage is over a hard limit that the change (adding addBytes and addArtifacts, which
// are negative for a change that frees space) grew toward: a change that does not add bytes or files is never
// refused, so overwriting with a smaller file or deleting always works. It also returns the limit refused
// ("bytes" or "artifacts").
func (l *Limits) Check(u Usage, addBytes, addArtifacts int64) (string, error) {
	if l == nil {
		return "", nil
	}
	if l.HardBytes > 0 && addBytes > 0 && u.Bytes > l.HardBytes {
		return "bytes", fmt.Errorf("%w: storing %d more bytes would make %d bytes, over the hard limit of %d bytes",
			ErrExceeded, addBytes, u.Bytes, l.HardBytes)
	}
	if l.HardArtifacts > 0 && addArtifacts > 0 && u.Artifacts > l.HardArtifacts {
		return "artifacts", fmt.Errorf("%w: storing %d more artifacts would make %d, over the hard limit of %d artifacts",
			ErrExceeded, addArtifacts, u.Artifacts, l.HardArtifacts)
	}
	return "", nil
}

// Soft describes the soft limits usage is over, or returns "" if none.
func (l *Limits) Soft(u Usage) string {
	if l == nil {
		return ""
	}
	switch {
	case l.SoftBytes > 0 && u.Bytes > l.SoftBytes:
		return fmt.Sprintf("the repository holds %d bytes, over its soft limit of %d bytes", u.Bytes, l.SoftBytes)
	case l.SoftArtifacts > 0 && u.Artifacts > l.SoftArtifacts:
		return fmt.Sprintf("the repository holds %d artifacts, over its soft limit of %d artifacts", u.Artifacts, l.SoftArtifacts)
	}
	return ""
}

type warningKey struct{}

type warning struct {
	mu  sync.Mutex
	msg string
}

// Warn records a soft-limit warning for the response to the request ctx belongs to, if Middleware serves it.
func Warn(ctx context.Context, msg string) {
	if w, _ := ctx.Value(warningKey{}).(*warning); w != nil {
		w.mu.Lock()
		w.msg = msg
		w.mu.Unlock()
	}
}

// Middleware adds WarningHeader to responses of requests whose uploads left a repository over a soft limit. The
// warning is recorded when the upload commits, before the handler writes its response.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		warn := &warning{}
		set := func(h http.Header) {
			warn.mu.Lock()
			msg := warn.msg
			warn.mu.Unlock()
			if msg != "" && h.Get(WarningHeader) == "" {
				h.Set(WarningHeader, msg)
			}
		}
		ww := httpsnoop.Wrap(w, httpsnoop.Hooks{
			WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
				return func(code int) {
					set(w.Header())
					next(code)
				}
			},
			Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
				return func(b []byte) (int, error) {
					set(w.Header()) // without WriteHeader; ignored once the header is out
					return next(b)
				}
			},
			ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
				return func(src io.Reader) (int64, error) {
					set(w.Header())
					return next(src)
				}
			},
		})
		next.ServeHTTP(ww, r.WithContext(context.WithValue(r.Context(), warningKey{}, warn)))
	})
}
