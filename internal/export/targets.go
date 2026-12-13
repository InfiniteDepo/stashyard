// SPDX-License-Identifier: Apache-2.0

package export

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// partSize is the S3 multipart part size and the Azure block size: the memory one export holds at a time.
// Smaller files are written with one request.
var partSize = 8 << 20

// Part-count limits of the targets: S3 multipart uploads have at most 10,000 parts, Azure block blobs at most
// 50,000 blocks.
const (
	maxS3Parts     = 10000
	maxAzureBlocks = 50000
)

// chunkSize is the part or block size for content of size bytes: partSize, or larger (a whole number of MiB) when
// partSize would need more than maxParts parts.
func chunkSize(size int64, maxParts int) int {
	if size <= int64(partSize)*int64(maxParts) {
		return partSize
	}
	const mib = 1 << 20
	per := (size + int64(maxParts) - 1) / int64(maxParts)
	return int((per + mib - 1) / mib * mib)
}

// MetadataSHA256 is the object metadata key that holds the hex sha256 of an exported file.
const MetadataSHA256 = "sha256"

// Object describes the content an export writes.
type Object struct {
	Size int64
	// Digest is "sha256:<hex>".
	Digest      string
	ContentType string
}

func (o Object) sha256() ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(o.Digest, "sha256:"))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("bad digest %q", o.Digest)
	}
	return b, nil
}

// Target is an export destination.
type Target interface {
	// Put writes the content of r under key, replacing any object there, so that it appears only when complete
	// and verified: the service checks a checksum of every request body, and Put compares the whole content with
	// o.Digest before completing the object. The object's metadata gets the hex sha256 (MetadataSHA256).
	Put(ctx context.Context, key string, r io.Reader, o Object) error
	// Delete removes key; a missing key is not an error.
	Delete(ctx context.Context, key string) error
}

// permanent marks target errors that retrying cannot fix (refused credentials, a missing bucket), so the export
// fails at once with the error instead of after every attempt.
type permanent struct{ err error }

func (p permanent) Error() string { return p.err.Error() }
func (p permanent) Unwrap() error { return p.err }

// IsPermanent reports whether a target error is not worth retrying.
func IsPermanent(err error) bool {
	var p permanent
	return errors.As(err, &p)
}

// urlQuery matches the query of a URL in an error message: everything from the "?" after a scheme and host up to
// the next space or quote.
var urlQuery = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'?]*)\?[^\s"']*`)

// Redact returns err with the query of every URL in it removed: an Azure SAS token travels in the query of the
// container URL, and a failed request's *url.Error repeats that URL. Use it on every export error before it is
// stored, logged or shown. The *url.Errors in err's chain are changed in place, so the chain keeps its types (and
// IsPermanent still sees a permanent error).
func Redact(err error) error {
	if err == nil {
		return nil
	}
	walk(err, func(e error) {
		if ue, ok := e.(*url.Error); ok { //nolint:errorlint // walk visits every error of the chain itself
			ue.URL = stripQuery(ue.URL)
		}
	})
	msg := err.Error()
	clean := urlQuery.ReplaceAllString(msg, "$1")
	if clean == msg {
		return err
	}
	return redacted{msg: clean, err: err}
}

// stripQuery removes the query and fragment of u, or all of u if it does not parse.
func stripQuery(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "(url redacted)"
	}
	p.RawQuery, p.ForceQuery, p.Fragment, p.RawFragment = "", false, "", ""
	p.User = nil
	return p.String()
}

// walk calls f on err and every error it wraps.
func walk(err error, f func(error)) {
	for err != nil {
		f(err)
		switch u := err.(type) { //nolint:errorlint // walking the chain by hand, including joined errors
		case interface{ Unwrap() []error }:
			for _, e := range u.Unwrap() {
				walk(e, f)
			}
			return
		case interface{ Unwrap() error }:
			err = u.Unwrap()
		default:
			return
		}
	}
}

// redacted is an error whose message had URL queries removed.
type redacted struct {
	msg string
	err error
}

func (r redacted) Error() string { return r.msg }
func (r redacted) Unwrap() error { return r.err }

// NewTarget builds the client of an export target with its decrypted secrets.
func NewTarget(ctx context.Context, t repo.ExportTarget, sec repo.ExportSecrets) (Target, error) {
	switch t.Type {
	case repo.ExportS3:
		return newS3Target(ctx, t, sec)
	case repo.ExportAzure:
		return newAzureTarget(t, sec)
	}
	return nil, fmt.Errorf("unknown export target type %q", t.Type)
}

// targetCache keeps one client per repository and target until the target's settings or secrets change.
type targetCache struct {
	open  func(string) (string, error)
	build func(context.Context, repo.ExportTarget, repo.ExportSecrets) (Target, error) // NewTarget; tests replace it
	mu    sync.Mutex
	m     map[string]cachedTarget
}

type cachedTarget struct {
	fingerprint string
	target      Target
}

func newTargetCache(open func(string) (string, error)) *targetCache {
	return &targetCache{open: open, build: NewTarget, m: map[string]cachedTarget{}}
}

func (c *targetCache) get(ctx context.Context, rp *repo.Repository, t repo.ExportTarget) (Target, error) {
	key := strconv.FormatInt(rp.ID, 10) + "/" + t.Name
	fp := rp.ExportFingerprint(t.Name)
	c.mu.Lock()
	ct, ok := c.m[key]
	c.mu.Unlock()
	if ok && ct.fingerprint == fp {
		return ct.target, nil
	}
	sec, err := rp.OpenExportSecrets(t.Name, c.open)
	if err != nil {
		return nil, err
	}
	dst, err := c.build(ctx, t, sec)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.m[key] = cachedTarget{fingerprint: fp, target: dst}
	c.mu.Unlock()
	return dst, nil
}

// readPart fills buf from r and reports how much it read; a short read means r is exhausted. Errors other than the
// end of r are returned, including a failed verification of the blob at its end.
func readPart(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return n, nil
	}
	return n, err
}

// errSize reports content that did not have the expected size.
func errSize(got, want int64) error {
	return fmt.Errorf("read %d bytes, want %d", got, want)
}
