// SPDX-License-Identifier: Apache-2.0

// Package fs is a storage.Driver on the local filesystem. Use it for single-node installs, development and tests;
// HA clusters need shared storage (S3 or Azure Blob, or a shared filesystem mounted on every node).
package fs

import (
	"context"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/infinitedepo/stashyard/internal/servertiming"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// tmpDir holds in-progress writes. It is inside root so renames stay on one filesystem, and its name contains a
// character that ValidateKey rejects, so it can never collide with a key.
const tmpDir = ".tmp~"

// Driver stores objects as files under a root directory.
type Driver struct {
	root string
}

var _ storage.Driver = (*Driver)(nil)

// New returns a driver rooted at dir, creating it if needed.
func New(dir string) (*Driver, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(abs, tmpDir), 0o750); err != nil {
		return nil, fmt.Errorf("fs storage: %w", err)
	}
	return &Driver{root: abs}, nil
}

func (d *Driver) path(key string) (string, error) {
	if err := storage.ValidateKey(key); err != nil {
		return "", err
	}
	return filepath.Join(d.root, filepath.FromSlash(key)), nil
}

func notFound(key string, err error) error {
	if errors.Is(err, iofs.ErrNotExist) {
		return fmt.Errorf("%w: %s", storage.ErrNotFound, key)
	}
	return err
}

// Put writes to a temporary file, syncs it, then renames it into place so readers never see a partial object, and
// syncs the directory, unless the object is temporary (storage.Temporary).
func (d *Driver) Put(ctx context.Context, key string, r io.Reader) (int64, error) {
	p, err := d.path(key)
	if err != nil {
		return 0, err
	}
	f, err := os.CreateTemp(filepath.Join(d.root, tmpDir), "put-*")
	if err != nil {
		return 0, err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()

	end := servertiming.Start(ctx, "body") // reading the body, hashing it as it streams, and writing it
	n, err := io.Copy(f, ctxReader{ctx, r})
	end()
	if err != nil {
		return n, err
	}
	end = servertiming.Start(ctx, "fsync")
	err = f.Sync()
	end()
	if err != nil {
		return n, err
	}
	if err := f.Close(); err != nil {
		return n, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return n, err
	}
	if err := os.Rename(tmp, p); err != nil {
		return n, err
	}
	ok = true
	// The file's content is synced above; the directory entry is synced only for an object that is to stay under
	// this name. A temporary one (an upload) is moved into place, and Move syncs the directory it lands in.
	if storage.IsTemporary(ctx) {
		return n, nil
	}
	defer servertiming.Start(ctx, "dirsync")()
	return n, syncDir(filepath.Dir(p))
}

// Get opens the file and returns a reader over the requested range.
func (d *Driver) Get(_ context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	p, err := d.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p) //nolint:gosec // G304: path is built from a validated key under root.
	if err != nil {
		return nil, notFound(key, err)
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	if length < 0 {
		return f, nil
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, length), f}, nil
}

// Stat returns the file's size and modification time.
func (d *Driver) Stat(_ context.Context, key string) (storage.Info, error) {
	p, err := d.path(key)
	if err != nil {
		return storage.Info{}, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return storage.Info{}, notFound(key, err)
	}
	if fi.IsDir() {
		return storage.Info{}, fmt.Errorf("%w: %s", storage.ErrNotFound, key)
	}
	return storage.Info{Key: key, Size: fi.Size(), ModTime: fi.ModTime()}, nil
}

// Move renames the file, creating the destination directory.
func (d *Driver) Move(ctx context.Context, src, dst string) error {
	ps, err := d.path(src)
	if err != nil {
		return err
	}
	pd, err := d.path(dst)
	if err != nil {
		return err
	}
	if _, err := os.Stat(ps); err != nil {
		return notFound(src, err)
	}
	if err := os.MkdirAll(filepath.Dir(pd), 0o750); err != nil {
		return err
	}
	if err := os.Rename(ps, pd); err != nil {
		return notFound(src, err)
	}
	defer servertiming.Start(ctx, "dirsync")()
	return syncDir(filepath.Dir(pd))
}

// Delete removes the file. Empty parent directories are left in place; they are harmless.
func (d *Driver) Delete(_ context.Context, key string) error {
	p, err := d.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, iofs.ErrNotExist) {
		return err
	}
	return nil
}

// List walks the directory tree under the prefix's directory and reports files whose key has the prefix.
func (d *Driver) List(ctx context.Context, prefix string, fn func(storage.Info) error) error {
	if err := storage.ValidatePrefix(prefix); err != nil {
		return err
	}
	// Walk from the deepest directory fully named by the prefix.
	dir := prefix
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i]
	} else {
		dir = ""
	}
	start := filepath.Join(d.root, filepath.FromSlash(dir))

	err := filepath.WalkDir(start, func(p string, e iofs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, iofs.ErrNotExist) {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, err := filepath.Rel(d.root, p)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if e.IsDir() {
			if key == tmpDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		fi, err := e.Info()
		if err != nil {
			if errors.Is(err, iofs.ErrNotExist) {
				return nil // deleted while walking
			}
			return err
		}
		return fn(storage.Info{Key: key, Size: fi.Size(), ModTime: fi.ModTime()})
	})
	return err
}

// Ping checks the root directory is writable.
func (d *Driver) Ping(_ context.Context) error {
	f, err := os.CreateTemp(filepath.Join(d.root, tmpDir), "ping-*")
	if err != nil {
		return fmt.Errorf("fs storage not writable: %w", err)
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

// CleanTemp removes in-progress write files left behind by a crash. Call it at startup on single-node installs;
// on a shared filesystem only remove files older than any possible in-flight write.
func (d *Driver) CleanTemp(olderThan func(os.FileInfo) bool) error {
	entries, err := os.ReadDir(filepath.Join(d.root, tmpDir))
	if err != nil {
		return err
	}
	for _, e := range entries {
		fi, err := e.Info()
		if err == nil && olderThan(fi) {
			_ = os.Remove(filepath.Join(d.root, tmpDir, e.Name()))
		}
	}
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // G304: directory under root.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	// Some filesystems do not support syncing directories; that is not a reason to fail the write.
	_ = f.Sync()
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
