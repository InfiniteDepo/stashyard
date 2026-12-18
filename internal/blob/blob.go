// SPDX-License-Identifier: Apache-2.0

// Package blob implements content-addressed blob storage and the upload commit protocol (ADR 0005).
//
// An upload is streamed to a temporary key while its sha256 is computed (Ingest). Committing it (Commit, inside the
// caller's transaction) upserts the blob row, which takes the row lock, then makes sure the content-addressed
// object exists, moving the temporary object into place if needed. Garbage collection takes the same row lock
// before deleting an object, so a commit and a collection of the same digest can never interleave.
package blob

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: MD5 is reported to clients (ADR 0020), never used to identify content.
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is reported to clients (ADR 0020), never used to identify content.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blobcache"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Errors returned by Ingest.
var (
	ErrDigestMismatch = errors.New("blob: content does not match the expected digest")
	ErrSizeMismatch   = errors.New("blob: content does not match the expected size")
	ErrTooLarge       = errors.New("blob: content exceeds the size limit")
	ErrNotFound       = errors.New("blob: not found")
)

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidDigest reports whether d is a well-formed "sha256:<hex>" digest.
func ValidDigest(d string) bool { return digestRE.MatchString(d) }

// Key returns the storage key of a digest.
func Key(digest string) string { return storage.BlobKey(strings.TrimPrefix(digest, "sha256:")) }

// Store ingests, commits, opens and collects blobs.
type Store struct {
	pool    *pgxpool.Pool
	storage storage.Driver
	cache   *blobcache.Cache
}

// NewStore returns a Store.
func NewStore(pool *pgxpool.Pool, d storage.Driver) *Store {
	return &Store{pool: pool, storage: d}
}

// SetCache puts a local disk cache in front of the object store for reads. Call it before serving.
func (s *Store) SetCache(c *blobcache.Cache) { s.cache = c }

// Storage returns the underlying driver.
func (s *Store) Storage() storage.Driver { return s.storage }

// Expect lists optional checks Ingest applies to the content.
type Expect struct {
	// Digest, if set, must equal the content's sha256 ("sha256:<hex>").
	Digest string
	// Size, if >= 0, must equal the content length. Use -1 for unknown.
	Size int64
	// MaxSize, if > 0, caps the content length.
	MaxSize int64
	// Checksums are other digests the content must match, such as npm's sha512 integrity or Maven's sha1.
	Checksums []Checksum
}

// Checksum is a digest the content must match, computed while it streams in.
type Checksum struct {
	// Name appears in mismatch errors, e.g. "sha512".
	Name string
	New  func() hash.Hash
	// Sum is the expected digest. Nil computes the digest without checking it, for Out.
	Sum []byte
	// Out, if set, receives the computed digest.
	Out *[]byte
}

// Upload is ingested content waiting to be committed or discarded.
type Upload struct {
	Digest string
	Size   int64
	// SHA1 and MD5 are the content's other digests, in hex. Commit records them on the blob for clients that ask for
	// them (ADR 0020); content is identified by Digest only.
	SHA1   string
	MD5    string
	tmpKey string
	store  *Store
}

// Ingest streams r to a temporary object while hashing it, and verifies the expectations. On success the caller
// must Commit the upload in a transaction or Discard it; uncommitted temporary objects are also swept by GC.
func (s *Store) Ingest(ctx context.Context, r io.Reader, exp Expect) (*Upload, error) {
	if exp.Digest != "" && !ValidDigest(exp.Digest) {
		return nil, fmt.Errorf("blob: invalid expected digest %q", exp.Digest)
	}
	tmp := "uploads/" + randomID()
	h := sha256.New()
	h1, h5 := sha1.New(), md5.New() //nolint:gosec // G401: reported checksums, see the imports
	writers := []io.Writer{h, h1, h5}
	extra := make([]hash.Hash, len(exp.Checksums))
	for i, c := range exp.Checksums {
		extra[i] = c.New()
		writers = append(writers, extra[i])
	}
	src := io.TeeReader(r, io.MultiWriter(writers...))
	if exp.MaxSize > 0 {
		src = &limitReader{r: src, n: exp.MaxSize}
	}
	// Temporary: Commit moves it to its content address, and that move makes the name durable.
	n, err := s.storage.Put(storage.Temporary(ctx), tmp, src)
	if err != nil {
		_ = s.storage.Delete(context.WithoutCancel(ctx), tmp)
		return nil, err
	}
	u := &Upload{Digest: digestOf(h), Size: n, SHA1: hex.EncodeToString(h1.Sum(nil)),
		MD5: hex.EncodeToString(h5.Sum(nil)), tmpKey: tmp, store: s}
	switch {
	case exp.Size >= 0 && n != exp.Size:
		err = fmt.Errorf("%w: got %d bytes, want %d", ErrSizeMismatch, n, exp.Size)
	case exp.Digest != "" && u.Digest != exp.Digest:
		err = fmt.Errorf("%w: got %s, want %s", ErrDigestMismatch, u.Digest, exp.Digest)
	}
	for i, c := range exp.Checksums {
		got := extra[i].Sum(nil)
		if c.Out != nil {
			*c.Out = got
		}
		if err == nil && c.Sum != nil && !bytes.Equal(got, c.Sum) {
			err = fmt.Errorf("%w: %s does not match", ErrDigestMismatch, c.Name)
		}
	}
	if err != nil {
		u.Discard(ctx)
		return nil, err
	}
	return u, nil
}

// Open reads an upload's content before it is committed, for formats that inspect what was uploaded (a gem's
// specification). It fails after Commit.
func (u *Upload) Open(ctx context.Context) (io.ReadCloser, error) {
	if u.tmpKey == "" {
		return nil, errors.New("blob: the upload is committed or discarded")
	}
	return u.store.storage.Get(ctx, u.tmpKey, 0, -1)
}

// Discard removes the temporary object of an upload that will not be committed. It is safe to call after Commit.
func (u *Upload) Discard(ctx context.Context) {
	if u.tmpKey != "" {
		_ = u.store.storage.Delete(context.WithoutCancel(ctx), u.tmpKey)
	}
}

// Commit records the blob in tx and makes sure its content-addressed object exists. Insert the rows that reference
// the blob in the same transaction: they become visible on every node when it commits. If the transaction rolls
// back, the object may remain without a row; GC removes such orphans after the grace period.
func (s *Store) Commit(ctx context.Context, tx pgx.Tx, u *Upload) error {
	// The upsert takes the row lock (or waits for GC holding it) and refreshes touched_at so GC skips this blob
	// for at least the grace period. It also fills the SHA-1 and MD5 of a blob recorded without them (by an older
	// release, or before the backfill reached it); the content is the same, so so are they.
	if _, err := tx.Exec(ctx, `
		INSERT INTO blobs (digest, size, sha1, md5) VALUES ($1, $2, nullif($3, ''), nullif($4, ''))
		ON CONFLICT (digest) DO UPDATE SET touched_at = now(),
			sha1 = coalesce(blobs.sha1, excluded.sha1), md5 = coalesce(blobs.md5, excluded.md5)`,
		u.Digest, u.Size, u.SHA1, u.MD5); err != nil {
		return fmt.Errorf("record blob: %w", err)
	}
	key := Key(u.Digest)
	info, err := s.storage.Stat(ctx, key)
	switch {
	case err == nil && info.Size == u.Size:
		// Already stored (deduplicated): drop our copy.
		u.Discard(ctx)
	case err == nil || errors.Is(err, storage.ErrNotFound):
		// Missing, or a wrong-sized leftover from a crash: put ours in place.
		if err := s.storage.Move(ctx, u.tmpKey, key); err != nil {
			return fmt.Errorf("move blob into place: %w", err)
		}
	default:
		return fmt.Errorf("stat blob: %w", err)
	}
	u.tmpKey = ""
	return nil
}

// Reference records in tx a new reference to a blob that is already stored, such as an image layer mounted from
// another repository, and returns its size. Like Commit it refreshes touched_at under the row lock, so a
// concurrent collection either finishes first (and Reference returns ErrNotFound) or skips the blob.
func (s *Store) Reference(ctx context.Context, tx pgx.Tx, digest string) (int64, error) {
	var size int64
	err := tx.QueryRow(ctx, "UPDATE blobs SET touched_at = now() WHERE digest = $1 RETURNING size", digest).Scan(&size)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("%w: %s", ErrNotFound, digest)
	}
	return size, err
}

// Exists reports whether a blob row exists.
func (s *Store) Exists(ctx context.Context, digest string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM blobs WHERE digest = $1)", digest).Scan(&ok)
	return ok, err
}

// Open reads a blob from offset; length < 0 reads to the end. Full reads are verified against the digest as they
// stream: if the stored bytes are corrupt, the final Read returns an error instead of io.EOF. With a disk cache,
// reads are served from it when the blob is cached, and full reads from the object store fill it.
func (s *Store) Open(ctx context.Context, digest string, size, offset, length int64) (io.ReadCloser, error) {
	return s.open(ctx, digest, size, offset, length, true)
}

// OpenOnce reads a whole blob that is read once, such as an upload chunk: a cached copy is used, but reading it
// never fills the disk cache.
func (s *Store) OpenOnce(ctx context.Context, digest string, size int64) (io.ReadCloser, error) {
	return s.open(ctx, digest, size, 0, -1, false)
}

func (s *Store) open(ctx context.Context, digest string, size, offset, length int64, fill bool) (io.ReadCloser, error) {
	full := offset == 0 && (length < 0 || length == size)
	if s.cache != nil {
		if rc, ok := s.cache.Get(digest, size, offset, length); ok {
			if full {
				// A cached copy that fails verification is dropped, so the client's retry reads the object store.
				return &verifyingReader{rc: rc, h: sha256.New(), want: digest, size: size,
					onBad: func() { s.cache.Remove(digest) }}, nil
			}
			return rc, nil
		}
	}
	rc, err := s.storage.Get(ctx, Key(digest), offset, length)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, digest)
	}
	if err != nil {
		return nil, err
	}
	if full {
		if s.cache != nil && fill {
			rc = s.cache.Fill(digest, size, rc)
		}
		return &verifyingReader{rc: rc, h: sha256.New(), want: digest, size: size}, nil
	}
	return rc, nil
}

func digestOf(h hash.Hash) string { return "sha256:" + hex.EncodeToString(h.Sum(nil)) }

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type limitReader struct {
	r io.Reader
	n int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if l.n < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

// verifyingReader hashes everything read and fails at EOF if the digest or size is wrong.
type verifyingReader struct {
	rc   io.ReadCloser
	h    hash.Hash
	want string
	size int64
	n    int64
	// onBad, if set, runs when the content fails verification.
	onBad func()
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	n, err := v.rc.Read(p)
	v.h.Write(p[:n])
	v.n += int64(n)
	if errors.Is(err, io.EOF) {
		if v.n != v.size {
			v.bad()
			return n, fmt.Errorf("blob %s: stored size %d, want %d", v.want, v.n, v.size)
		}
		if got := digestOf(v.h); got != v.want {
			v.bad()
			return n, fmt.Errorf("blob %s: stored content hashes to %s", v.want, got)
		}
	}
	return n, err
}

func (v *verifyingReader) bad() {
	if v.onBad != nil {
		v.onBad()
	}
}

func (v *verifyingReader) Close() error { return v.rc.Close() }
