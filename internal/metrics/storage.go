// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/infinitedepo/stashyard/internal/storage"
)

// Storage wraps an object store driver to count and time its operations. Readers returned by Get are the
// driver's own, so streaming keeps any zero-copy path (sendfile) the driver offers.
func Storage(d storage.Driver) storage.Driver { return instrumented{d} }

type instrumented struct{ d storage.Driver }

func observe(op string, start time.Time, err error) {
	result := "ok"
	switch {
	case errors.Is(err, storage.ErrNotFound):
		result = "not_found"
	case err != nil:
		result = "error"
	}
	StorageOps.WithLabelValues(op, result).Inc()
	StorageDuration.WithLabelValues(op).Observe(time.Since(start).Seconds())
}

func (s instrumented) Put(ctx context.Context, key string, r io.Reader) (int64, error) {
	start := time.Now()
	n, err := s.d.Put(ctx, key, r)
	observe("put", start, err)
	StorageWrittenBytes.Add(float64(n))
	return n, err
}

func (s instrumented) Get(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	start := time.Now()
	rc, err := s.d.Get(ctx, key, offset, length)
	observe("get", start, err)
	return rc, err
}

func (s instrumented) Stat(ctx context.Context, key string) (storage.Info, error) {
	start := time.Now()
	i, err := s.d.Stat(ctx, key)
	observe("stat", start, err)
	return i, err
}

func (s instrumented) Move(ctx context.Context, src, dst string) error {
	start := time.Now()
	err := s.d.Move(ctx, src, dst)
	observe("move", start, err)
	return err
}

func (s instrumented) Delete(ctx context.Context, key string) error {
	start := time.Now()
	err := s.d.Delete(ctx, key)
	observe("delete", start, err)
	return err
}

func (s instrumented) List(ctx context.Context, prefix string, fn func(storage.Info) error) error {
	start := time.Now()
	err := s.d.List(ctx, prefix, fn)
	observe("list", start, err)
	return err
}

func (s instrumented) Ping(ctx context.Context) error {
	start := time.Now()
	err := s.d.Ping(ctx)
	observe("ping", start, err)
	return err
}
