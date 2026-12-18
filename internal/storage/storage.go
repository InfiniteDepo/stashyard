// SPDX-License-Identifier: Apache-2.0

// Package storage defines the object store interface every blob backend implements (ADR 0005).
//
// Keys are slash-separated relative paths made of [A-Za-z0-9._-] segments, for example
// "blobs/sha256/ab/abcd..." or "uploads/0f6e...". Drivers never interpret keys beyond that.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// temporaryKey marks a context whose Put writes a temporary object.
type temporaryKey struct{}

// Temporary returns ctx for a Put of a temporary object: one that is moved into place before anything refers to it
// (an upload, which blob.Store.Commit moves to its content address), or deleted. Its content must still be durable
// once Put returns, since Move keeps it, but its name need not: after a crash it is abandoned anyway. A driver may
// skip what only makes the name durable (the filesystem driver's directory fsync).
func Temporary(ctx context.Context) context.Context {
	return context.WithValue(ctx, temporaryKey{}, true)
}

// IsTemporary reports whether ctx is for a Put of a temporary object (Temporary).
func IsTemporary(ctx context.Context) bool { v, _ := ctx.Value(temporaryKey{}).(bool); return v }

// ErrNotFound is returned (wrapped) when a key does not exist.
var ErrNotFound = errors.New("storage: not found")

// Info describes a stored object.
type Info struct {
	Key     string
	Size    int64
	ModTime time.Time
}

// Driver is an object store. Implementations must be safe for concurrent use.
type Driver interface {
	// Put stores the full content of r under key, replacing any existing object. The object becomes visible
	// only once all bytes are written: readers never see a partial object. It returns the number of bytes stored.
	Put(ctx context.Context, key string, r io.Reader) (int64, error)

	// Get opens the object for reading from offset. length < 0 reads to the end. The caller closes the reader.
	Get(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error)

	// Stat returns the object's metadata, or an error wrapping ErrNotFound.
	Stat(ctx context.Context, key string) (Info, error)

	// Move renames src to dst, replacing dst if it exists. src no longer exists afterwards.
	Move(ctx context.Context, src, dst string) error

	// Delete removes key. Deleting a missing key is not an error.
	Delete(ctx context.Context, key string) error

	// List calls fn for every object whose key starts with prefix, in no particular order. If fn returns an
	// error, List stops and returns it.
	List(ctx context.Context, prefix string, fn func(Info) error) error

	// Ping checks the backend is reachable and usable, for readiness probes.
	Ping(ctx context.Context) error
}

// ValidateKey reports whether key is a well-formed storage key.
func ValidateKey(key string) error {
	if key == "" || len(key) > 1024 {
		return fmt.Errorf("storage: invalid key length %d", len(key))
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("storage: invalid key %q", key)
		}
		for _, c := range seg {
			if !keyChar(c) {
				return fmt.Errorf("storage: invalid character %q in key %q", c, key)
			}
		}
	}
	return nil
}

func keyChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
}

// ValidatePrefix is like ValidateKey but allows an empty prefix and a trailing slash.
func ValidatePrefix(prefix string) error {
	p := strings.TrimSuffix(prefix, "/")
	if p == "" {
		return nil
	}
	return ValidateKey(p)
}

// BlobKey returns the content-addressed key for a hex sha256 digest.
func BlobKey(hexDigest string) string {
	return "blobs/sha256/" + hexDigest[:2] + "/" + hexDigest
}
